// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::{BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use busbar_contract::secret_ref::SecretRef;

pub struct ProviderCfg {
    /// The wire format the provider speaks, as the catalog (or a deployment override) names it, carried
    /// as an opaque word. The kernel supplies no wire format of its own (BUSBAR-1.6.0.md #49: the kernel
    /// contains zero transport-protocol literals), so an omitted key here is EMPTY. A resolved
    /// provider always carries one, because the catalog's `ProviderDef::protocol` is required; the
    /// default for a key omitted elsewhere is the speaking plane's own.
    pub protocol: String,
    pub base_url: String,
    /// The provider credential as a SECRET REFERENCE - `{ env: VAR }`, `{ file: … }`, or a
    /// secret module. Resolved once at startup; the resolved value never appears in config or logs.
    pub api_key: SecretRef,
    /// Active health-probe settings for this provider's lanes (mode + interval + timeout).
    pub health: Option<HealthCfg>,

    pub error_map: HashMap<String, String>,
    /// Optional upstream request-path override (see ProviderDef::path).
    pub path: Option<String>,
    /// Optional path-BASE override (see ProviderDef::path_base) — replaces the hardcoded base
    /// segment of a protocol that carries the member in the URL, so the per-request member-and-verb suffix is
    /// appended to it.
    pub path_base: Option<String>,
    /// Token endpoint for the client-credentials auth style (see ProviderDef::token_url).
    pub token_url: Option<String>,
    /// Scope for the client-credentials auth style (see ProviderDef::scope).
    pub scope: Option<String>,
    /// JWT-bearer assertion `sub` (subject) claim for `auth: jwt-bearer` (see ProviderDef::subject).
    pub subject: Option<String>,
    /// Optional auth-style override (see ProviderDef::auth).
    pub auth: Option<ProviderAuth>,
    /// Per-provider SURGICAL escape hatch: the cloud-metadata hosts/IPs to UNBLOCK for THIS
    /// provider's `base_url` (and path-override composition) only. Each entry carves a single
    /// exception out of the metadata denylist (hardcoded ∪ `security.blocked_metadata_hosts`) — e.g.
    /// `allow_metadata_hosts: ["169.254.169.254"]` lets only this provider reach IMDS while every
    /// OTHER metadata endpoint (and every other provider) stays blocked. An entry is matched with the
    /// SAME canonicalization as the block check, so an IP entry also unblocks its obfuscated spellings
    /// (decimal-int, IPv4-mapped IPv6, trailing-dot). For an everywhere-unblock use
    /// `security.allow_metadata_hosts`; for a full disable use `security.allow_all_metadata`.
    /// Loopback / RFC-1918 / CGNAT / public targets are allowed regardless — a client never chooses a
    /// provider URL (member NAME → operator member set → operator URL), so private upstreams pose no
    /// client-driven SSRF and local upstreams "just work" with no entry. Default empty
    /// (all metadata blocked).
    pub allow_metadata_hosts: Vec<String>,
    /// The provider's options: every key of the entry that is not one of
    /// the keys above, under its far end's own wire name (an organization header, an API-version query key,
    /// ...), carried unread into the plane's table. The plane that speaks the provider's wire format
    /// judges each one against that wire format's list ([`judge_options`]); the kernel names none.
    /// Read by [`deployments`] beside the typed keys, so a typed key's refusal keeps its path and
    /// position.
    pub options: ProviderTable,
}
impl ProviderCfg {
    /// Borrow the exact authoring representation under concrete kernel authority.
    pub fn authoring<'a>(
        &'a self,
        seal: &'a busbar_contract::caps::KernelSeal,
    ) -> impl Serialize + 'a {
        #[derive(Serialize)]
        struct View<'a, F0: Serialize> {
            protocol: &'a String,
            base_url: &'a String,
            api_key: F0,
            health: &'a Option<HealthCfg>,
            error_map: &'a HashMap<String, String>,
            path: &'a Option<String>,
            path_base: &'a Option<String>,
            token_url: &'a Option<String>,
            scope: &'a Option<String>,
            subject: &'a Option<String>,
            auth: &'a Option<ProviderAuth>,
            allow_metadata_hosts: &'a Vec<String>,
        }
        View {
            protocol: &self.protocol,
            base_url: &self.base_url,
            api_key: self.api_key.authoring(seal),
            health: &self.health,
            error_map: &self.error_map,
            path: &self.path,
            path_base: &self.path_base,
            token_url: &self.token_url,
            scope: &self.scope,
            subject: &self.subject,
            auth: &self.auth,
            allow_metadata_hosts: &self.allow_metadata_hosts,
        }
    }
}

#[derive(Deserialize)]
#[serde(remote = "ProviderCfg", deny_unknown_fields)]
struct ProviderCfgCore {
    #[serde(default)]
    protocol: String,
    base_url: String,
    api_key: SecretRef,
    #[serde(default)]
    health: Option<HealthCfg>,

    error_map: HashMap<String, String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    path_base: Option<String>,
    #[serde(default)]
    token_url: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    auth: Option<ProviderAuth>,
    #[serde(default)]
    allow_metadata_hosts: Vec<String>,
    #[serde(skip)]
    options: ProviderTable,
}

/// Active health-probe mode for a provider's lanes.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum HealthMode {
    /// No active probing. Health is inferred purely from organic traffic (the breaker trips on
    /// real failures and recovers via the half-open probe). This is the default.
    #[default]
    None,
    /// Periodically re-probe ONLY lanes that are currently tripped (Open/HalfOpen), so a recovered
    /// upstream is picked back up promptly instead of waiting for organic traffic to probe it.
    Dead,
    /// Periodically probe EVERY lane, so a silently-dead upstream is tripped out before real
    /// traffic hits it. Sends a tiny billable request per interval — opt-in.
    Active,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct HealthCfg {
    /// Probing strategy (see `HealthMode`). Defaults to `none` — a `health:` block with only an
    /// interval does nothing until a mode is chosen.
    #[serde(default)]
    pub mode: HealthMode,
    /// Seconds between probes for this provider's lanes (default 30, floored at 1).
    #[serde(default)]
    pub interval_secs: Option<u64>,
    /// Per-probe request timeout in seconds (default 5, floored at 1).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// Provider definition - vetted knowledge shipped in providers.yaml (no keys). Read by [`catalog`]:
/// its typed keys ([`CATALOG_KEYS`]) here, every other key into [`Self::options`]. The catalog reads the
/// connection library's one grammar: the destination is `base_url` or `url` (its second spelling, read into
/// [`Self::base_url`]), or a `command` (an option, so `base_url` is empty); `tls`, `command` and every other
/// connection key a plane takes are options, judged by the plane that reaches the entry, so a plane that does not
/// take one refuses it and none is ignored.
#[derive(Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ProviderDef {
    #[serde(skip)]
    pub authored: AuthoredProvider,
    pub protocol: String,
    pub base_url: String,
    #[serde(default)]
    pub error_map: HashMap<String, String>,
    #[serde(default)]
    pub health: Option<HealthCfg>,
    /// Optional override of the upstream request path appended to `base_url`. Defaults to the
    /// protocol's standard path. Use it for providers that embed the API version
    /// in `base_url` and serve the protocol's path without its version segment, e.g. `base_url: .../api/v4` +
    /// `path: /<the protocol's path without the version>`.
    #[serde(default)]
    pub path: Option<String>,
    /// Optional path-BASE override for protocols that carry the member in the URL: replaces the protocol's
    /// hardcoded base segment so the per-request member-and-verb suffix is appended
    /// to a different layout. Unlike `path` (a static full path that ignores the member), `path_base`
    /// keeps the member in the URL — e.g. `path_base:
    /// /v1/projects/{project}/<members>`.
    #[serde(default)]
    pub path_base: Option<String>,
    /// Token endpoint for the client-credentials auth style — the URL busbar POSTs the client
    /// credentials to for a bearer. Required for that auth style; ignored otherwise. E.g.
    /// `https://login.example.com/{tenant}/token`.
    #[serde(default)]
    pub token_url: Option<String>,
    /// Scope for the client-credentials auth style. Required for that auth style; ignored
    /// otherwise. E.g. `https://api.example.com/.default`.
    #[serde(default)]
    pub scope: Option<String>,
    /// JWT-bearer assertion `sub` (subject) claim for `auth: jwt-bearer` (RFC 7523 §3). Optional and
    /// UNSET by default — omitted entirely, not merely empty. Google's own client libraries
    /// (`google-auth-python` et al.) only emit `sub` when a subject/impersonation is explicitly
    /// configured, because for a Google service account the mere PRESENCE of `sub` switches the grant
    /// into domain-wide-delegation/impersonation semantics regardless of its value — so this must stay
    /// opt-in, never defaulted to `iss`, or every plain (non-delegated) service account (e.g. the
    /// shipped service-account setup) starts failing `unauthorized_client`/`invalid_grant`. Set this only when
    /// impersonating a specific principal (Google domain-wide delegation) or when a non-Google IdP's
    /// jwt-bearer profile requires `sub`. Ignored for every other auth style.
    #[serde(default)]
    pub subject: Option<String>,
    /// Optional auth-style override: a style a loaded auth plugin declares ([`ProviderAuth`]).
    /// Omitted, the protocol's native auth.
    #[serde(default)]
    pub auth: Option<ProviderAuth>,
    /// Catalog default for the per-provider metadata allow-override (see
    /// `ProviderCfg::allow_metadata_hosts`). A deployment's `allow_metadata_hosts` (`Some`) replaces
    /// this; `None` falls back to the catalog list. Default empty (all metadata blocked).
    #[serde(default)]
    pub allow_metadata_hosts: Vec<String>,
    /// The entry's OPTIONS: every key that is not one of the keys above, under its far end's own
    /// wire name, judged at resolve by the plane that speaks its wire format;
    /// the catalog follows the `config.yaml` rule (see [`ProviderDeploy::options`]).
    #[serde(skip)]
    pub options: ProviderTable,
}

#[derive(Deserialize)]
#[serde(remote = "ProviderDef", deny_unknown_fields)]
struct ProviderDefCore {
    #[serde(skip)]
    authored: AuthoredProvider,
    protocol: String,
    // Required unless the entry states `command`: judged once the whole entry is read (`missing_field`).
    #[serde(default)]
    base_url: String,
    #[serde(default)]
    error_map: HashMap<String, String>,
    #[serde(default)]
    health: Option<HealthCfg>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    path_base: Option<String>,
    #[serde(default)]
    token_url: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    auth: Option<ProviderAuth>,
    #[serde(default)]
    allow_metadata_hosts: Vec<String>,
    #[serde(skip)]
    options: ProviderTable,
}

/// Provider deployment - operator config in config.yaml (names provider + supplies key).
#[derive(Clone)]
pub struct ProviderDeploy {
    pub authored: AuthoredProvider,
    /// The provider credential as a SECRET REFERENCE. Replaces the removed `api_key_env:`
    /// (`api_key_env: VAR` becomes `api_key: { env: VAR }`).
    pub api_key: SecretRef,
    pub protocol: Option<String>,
    pub base_url: Option<String>,
    pub error_map: Option<HashMap<String, String>>,
    /// Optional upstream request-path override (see ProviderDef::path).
    pub path: Option<String>,
    /// Optional path-BASE override (see ProviderDef::path_base) — replaces the hardcoded base
    /// segment of a protocol that carries the member in the URL, so the per-request member-and-verb suffix is
    /// appended to it.
    pub path_base: Option<String>,
    /// Token endpoint for the client-credentials auth style (see ProviderDef::token_url).
    pub token_url: Option<String>,
    /// Scope for the client-credentials auth style (see ProviderDef::scope).
    pub scope: Option<String>,
    /// JWT-bearer assertion `sub` claim for `auth: jwt-bearer` (see ProviderDef::subject). Opt-in;
    /// unset (the default) means no `sub` claim, unchanged from before this field existed.
    pub subject: Option<String>,
    /// Optional auth-style override (see ProviderDef::auth).
    pub auth: Option<ProviderAuth>,
    /// Per-provider metadata allow-override (see `ProviderCfg::allow_metadata_hosts`). `Some` REPLACES
    /// the catalog default; `None` falls back to the catalog's `allow_metadata_hosts`.
    pub allow_metadata_hosts: Option<Vec<String>>,
    /// Optional active health-probe settings (see ProviderDef::health). Overrides the catalog's
    /// `health` when set; this is the block the shipped `config.yaml` documents under a provider.
    pub health: Option<HealthCfg>,
    /// The operator's acceptance of plaintext for the provider's own token endpoint (`token_url`), as
    /// written: the `insecure_transport` of the outbound auth binding core opens for the provider
    /// (`<p>-outbound`, which no config block names), read by [`super::min3::parse_min3`] and keyed
    /// (`providers`, `<p>`). Loopback only: refused unless the effective `token_url` is on a loopback
    /// host (TRANSPORT-SECURITY-POLICY §4, docs/configuration.md "The plaintext rule").
    pub insecure_transport: Option<busbar_contract::yaml::Value>,
    /// The provider's options: every key of the entry that is not one of
    /// the keys above, under its far end's own wire name (an organization header, an API-version query key,
    /// ...), carried unread into the plane's table. The plane that speaks the provider's wire format
    /// judges each one against that wire format's list ([`judge_options`]); the kernel names none.
    /// Read by [`deployments`] beside the typed keys, so a typed key's refusal keeps its path and
    /// position.
    pub options: ProviderTable,
}
impl ProviderDeploy {
    /// Borrow the exact authoring representation under concrete kernel authority.
    pub fn authoring<'a>(
        &'a self,
        seal: &'a busbar_contract::caps::KernelSeal,
    ) -> impl Serialize + 'a {
        #[derive(Serialize)]
        struct View<'a, F0: Serialize> {
            api_key: F0,
            protocol: &'a Option<String>,
            base_url: &'a Option<String>,
            error_map: &'a Option<HashMap<String, String>>,
            path: &'a Option<String>,
            path_base: &'a Option<String>,
            token_url: &'a Option<String>,
            scope: &'a Option<String>,
            subject: &'a Option<String>,
            auth: &'a Option<ProviderAuth>,
            allow_metadata_hosts: &'a Option<Vec<String>>,
            health: &'a Option<HealthCfg>,
            #[serde(skip_serializing_if = "Option::is_none")]
            insecure_transport: Option<&'a busbar_contract::yaml::Value>,
        }
        View {
            api_key: self.api_key.authoring(seal),
            protocol: &self.protocol,
            base_url: &self.base_url,
            error_map: &self.error_map,
            path: &self.path,
            path_base: &self.path_base,
            token_url: &self.token_url,
            scope: &self.scope,
            subject: &self.subject,
            auth: &self.auth,
            allow_metadata_hosts: &self.allow_metadata_hosts,
            health: &self.health,
            insecure_transport: self.insecure_transport.as_ref(),
        }
    }
}

#[derive(Deserialize)]
#[serde(remote = "ProviderDeploy", deny_unknown_fields)]
struct ProviderDeployCore {
    #[serde(skip)]
    authored: AuthoredProvider,
    // Absent only beside `auth:` (judged in `missing_field`): the bound instance holds the credential.
    #[serde(default = "SecretRef::none")]
    api_key: SecretRef,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    error_map: Option<HashMap<String, String>>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    path_base: Option<String>,
    #[serde(default)]
    token_url: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    auth: Option<ProviderAuth>,
    #[serde(default)]
    allow_metadata_hosts: Option<Vec<String>>,
    #[serde(default)]
    health: Option<HealthCfg>,
    #[serde(default, deserialize_with = "busbar_contract::yaml::untyped_option")]
    insecure_transport: Option<busbar_contract::yaml::Value>,
    #[serde(skip)]
    options: ProviderTable,
}

/// Opaque provider auth selection: either an admitted outbound style or an explicit auth
/// instance. The native binding pass resolves its owner against the candidate image set.
#[derive(Debug, Serialize, Clone, PartialEq, Eq, Hash)]
#[serde(transparent)]
pub struct ProviderAuth(String);

impl ProviderAuth {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn named(word: impl Into<String>) -> Self {
        Self(word.into())
    }
}

impl<'de> Deserialize<'de> for ProviderAuth {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let word = String::deserialize(d)?;
        // May name either an admitted outbound style or an explicit auth instance. The
        // immutable native binding pass resolves the owner; a process-global list cannot.
        if word.is_empty() || word.chars().any(char::is_control) {
            return Err(serde::de::Error::custom(
                "auth must name a style or instance",
            ));
        }
        Ok(Self(word))
    }
}

#[cfg(test)]
fn provider_auth_from_declared_word(
    word: String,
    declared: &[busbar_contract::auth_calls::DeclaredStyle],
) -> Result<ProviderAuth, String> {
    if declared.iter().any(|s| s.name == word) {
        return Ok(ProviderAuth(word));
    }
    Err(unknown_style(&word, declared))
}

#[cfg(test)]
fn unknown_style(word: &str, declared: &[busbar_contract::auth_calls::DeclaredStyle]) -> String {
    let quoted: Vec<String> = declared.iter().map(|s| format!("`{}`", s.name)).collect();
    match quoted.as_slice() {
        [] => format!("unknown variant `{word}`, there are no variants"),
        [one] => format!("unknown variant `{word}`, expected {one}"),
        [a, b] => format!("unknown variant `{word}`, expected {a} or {b}"),
        all => format!(
            "unknown variant `{word}`, expected one of {}",
            all.join(", ")
        ),
    }
}

pub type ProviderTable = serde_json::Map<String, Value>;

/// Source positions retained until merged provider validation; never credential values.
#[derive(Clone, Debug, Default)]
pub struct AuthoredProvider {
    pub keys: BTreeSet<String>,
    pub unset: BTreeSet<String>,
}

const NULLABLE_PROVIDER_KEYS: &[&str] = &[
    "protocol",
    "base_url",
    "health",
    "error_map",
    "path",
    "path_base",
    "token_url",
    "scope",
    "subject",
    "auth",
    "allow_metadata_hosts",
];

trait AuthoredEntry {
    fn note_authored(&mut self, authored: AuthoredProvider);
    /// The typed field an entry must write and did not, judged once the whole entry is read, beside the
    /// keys it carried as options. `None` when nothing is missing.
    fn missing_field(&self, _options: &ProviderTable) -> Option<&'static str> {
        None
    }
}
impl AuthoredEntry for ProviderCfg {
    fn note_authored(&mut self, _authored: AuthoredProvider) {}
}
impl AuthoredEntry for ProviderDef {
    fn note_authored(&mut self, authored: AuthoredProvider) {
        self.authored = authored;
    }
    /// A catalog entry states its one destination, as the connection library reads it: a URL (`base_url`, or
    /// `url`, its second spelling) or a `command`. Stating neither is refused as 1.5.5 refused it, a missing
    /// `base_url`.
    fn missing_field(&self, options: &ProviderTable) -> Option<&'static str> {
        (!self.authored.keys.contains(URL_ALIAS) && !options.contains_key(LIBRARY_COMMAND_KEY))
            .then_some(URL_ALIAS)
    }
}
impl AuthoredEntry for ProviderDeploy {
    fn note_authored(&mut self, authored: AuthoredProvider) {
        self.authored = authored;
    }
    /// A deployment states its credential (`api_key`, `none` for none), as 1.5.5 required, unless its `auth:`
    /// binds one: `auth: <instance>` names an `identity-providers:` instance that holds the secret, so the entry
    /// carries no credential of its own (the documented `providers.<name>.auth` form).
    fn missing_field(&self, _options: &ProviderTable) -> Option<&'static str> {
        (!self.authored.keys.contains(LIBRARY_CREDENTIAL_KEY) && self.auth.is_none())
            .then_some(LIBRARY_CREDENTIAL_KEY)
    }
}

pub const CORE_PROVIDER_KEYS: &[&str] = &[
    "protocol",
    "api_key",
    "base_url",
    "path",
    "path_base",
    "token_url",
    "scope",
    "subject",
    "auth",
    "allow_metadata_hosts",
    "health",
    // How core reaches and trusts the entry (ARCH-PLAN D2): core's upstream grammar, never a plane's key.
    "tls",
];

/// The key of an entry's TLS identity (`tls.trust`, `tls.pin_spki`, `tls.client_identity`), core's.
const PROVIDER_TLS_KEY: &str = "tls";

/// ONE RESOLVED PROVIDER: its catalog definition merged with its deployment. The kernel-owned keys
/// typed, the rest an opaque [`ProviderTable`]. Not config grammar (it is never parsed), so it is not
/// in the config-schema fingerprint; the grammar is [`ProviderDef`] / [`ProviderDeploy`].
#[derive(Clone)]
pub struct ResolvedProvider {
    /// The upstream base URL (the destination core dials and guards).
    pub base_url: String,
    /// The provider credential as a SECRET REFERENCE, resolved core-side and never handed to a plane.
    pub api_key: SecretRef,
    /// Active health-probe settings for this provider's lanes.
    pub health: Option<HealthCfg>,
    /// The request-path override composed onto `base_url` (a destination fact).
    pub path: Option<String>,
    /// The path-BASE override composed onto `base_url` (a destination fact).
    pub path_base: Option<String>,
    /// The token endpoint of the client-credentials auth style (see [`ProviderDef::token_url`]).
    pub token_url: Option<String>,
    /// The scope of the client-credentials auth style (see [`ProviderDef::scope`]).
    pub scope: Option<String>,
    /// JWT-bearer assertion `sub` claim for `auth: jwt-bearer`.
    pub subject: Option<String>,
    /// The auth-style override.
    pub auth: Option<ProviderAuth>,
    /// The per-provider metadata allow-override (see `ProviderCfg::allow_metadata_hosts`).
    pub allow_metadata_hosts: Vec<String>,
    /// The entry's TLS identity (`tls:`) as written, read by core's upstream grammar when the entry is dialled
    /// (ARCH-PLAN D2) and never handed to a plane.
    pub tls: Option<Value>,
    /// Every other key of the entry, unread.
    pub table: ProviderTable,
}

/// The entry's `tls:` taken out of its plane table: core's, never the plane's. A null (unset) is none.
fn take_tls(table: &mut ProviderTable) -> Option<Value> {
    table.remove(PROVIDER_TLS_KEY).filter(|v| !v.is_null())
}

trait PlaneFields {
    fn plane_table(&self) -> ProviderTable;
}

macro_rules! plane_fields {
    ($($ty:ty),+ $(,)?) => {$(
        impl PlaneFields for $ty {
            fn plane_table(&self) -> ProviderTable {
                // The legacy internal table retains its protocol discriminator; native projection
                // excludes it using CORE_PROVIDER_KEYS. Credentials never enter
                // this projection, even transiently while constructing an intermediate object.
                let Value::Object(mut table) = serde_json::json!({
                    "protocol": self.protocol, "error_map": self.error_map,
                }) else { unreachable!() };
                drop_unset(&mut table);
                table
            }
        }
    )+};
}
plane_fields!(ProviderCfg, ProviderDef, ProviderDeploy);

fn with_options<T: PlaneFields>(entry: &T, options: &ProviderTable) -> ProviderTable {
    let mut table = entry.plane_table();
    for (name, value) in options {
        table.insert(name.clone(), value.clone());
    }
    table
}

pub const DEPLOY_KEYS: &[&str] = &[
    "api_key",
    "protocol",
    "base_url",
    "error_map",
    "path",
    "path_base",
    "token_url",
    "scope",
    "subject",
    "auth",
    "allow_metadata_hosts",
    "health",
    "insecure_transport",
];

pub fn deployments<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<HashMap<String, ProviderDeploy>, D::Error> {
    let entries: HashMap<String, ProviderDeploy> = unique_entries(de)?;
    Ok(entries)
}

pub const CATALOG_KEYS: &[&str] = &[
    "protocol",
    "base_url",
    "error_map",
    "health",
    "path",
    "path_base",
    "token_url",
    "scope",
    "subject",
    "auth",
    "allow_metadata_hosts",
];

pub fn catalog_grammar_keys() -> &'static [&'static str] {
    super::grammar_fields::struct_keys(ProviderDefCore::deserialize)
}

/// Every key spelling the catalog reads: the typed grammar's keys and the second spellings it takes
/// ([`CATALOG_ALIASES`], e.g. `url` for `base_url`). A catalog entry written with a second spelling is
/// one the grammar reads, so a caller judging which keys the catalog reads must not call it stray.
pub fn catalog_written_keys() -> impl Iterator<Item = &'static str> {
    catalog_grammar_keys()
        .iter()
        .copied()
        .chain(CATALOG_ALIASES.iter().map(|(written, _)| *written))
}

#[cfg(test)]
pub(super) fn deploy_grammar_keys() -> &'static [&'static str] {
    super::grammar_fields::struct_keys(ProviderDeployCore::deserialize)
}

/// The provider catalog under `grammar`, the grammar of this read: every entry's secret shorthand
/// is read by the read's own context, which governs the entries' own.
pub fn catalog<'de, D: serde::Deserializer<'de>>(
    de: D,
    grammar: &super::Grammar,
) -> Result<HashMap<String, ProviderDef>, D::Error> {
    struct Entries(HashMap<String, ProviderDef>);
    impl<'de> Deserialize<'de> for Entries {
        fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
            let entries = unique_entries(de)?;
            refuse_catalog_keys::<D::Error>(&entries)?;
            Ok(Entries(entries))
        }
    }
    busbar_contract::secret_ref::context::deserialize::<Entries, _>(de, &grammar.sugars)
        .map(|entries| entries.0)
}

/// [`catalog`], also returning what the catalog used of `grammar` (§3.8): its shorthand words and
/// every provider's outbound auth style.
fn catalog_used<'de, D: serde::Deserializer<'de>>(
    de: D,
    grammar: &super::Grammar,
) -> Result<(HashMap<String, ProviderDef>, super::grammar::Used), D::Error> {
    struct Entries(HashMap<String, ProviderDef>);
    impl<'de> Deserialize<'de> for Entries {
        fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
            let entries = unique_entries(de)?;
            refuse_catalog_keys::<D::Error>(&entries)?;
            Ok(Entries(entries))
        }
    }
    let words = busbar_contract::secret_ref::context::UsedWords::default();
    let entries = busbar_contract::secret_ref::context::deserialize_recording::<Entries, _>(
        de,
        &grammar.sugars,
        &words,
    )?
    .0;
    let mut used = super::grammar::Used::default();
    used.absorb(words);
    used.styles = entries
        .values()
        .filter_map(|def| def.auth.as_ref())
        .map(|style| style.as_str().to_owned())
        .collect();
    Ok((entries, used))
}

/// [`catalog_from_str`] with what the catalog used ([`catalog_used`]).
pub fn catalog_from_str_used(
    text: &str,
    grammar: &super::Grammar,
) -> Result<(HashMap<String, ProviderDef>, super::grammar::Used), busbar_contract::yaml::Error> {
    busbar_contract::yaml::with_deserializer(text, |d| catalog_used(d, grammar))
}

/// An admin request body's provider catalog, decoded with the body. A catalog entry holds no secret
/// reference position (its options are carried raw and judged at resolve), so the catalog reads the
/// same under every grammar: it is read under none, never under what the live secret axis holds,
/// and the body's deployment is read under its own phase 1 (SECRET-SHORTHAND-BOOT §3.12).
pub fn catalog_canonical<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<HashMap<String, ProviderDef>, D::Error> {
    catalog(
        de,
        &super::Grammar::new(
            busbar_contract::secret_ref::Sugars::default(),
            std::collections::BTreeMap::new(),
            Vec::new(),
        ),
    )
}

/// A catalog states endpoints only: an entry holding the credential or a consent key
/// ([`CATALOG_REFUSED_KEYS`]) is refused, naming the entry and the key, never the value. The read's caller names
/// the file. Such a key is never a typed catalog key, so it is read into the entry's options.
fn refuse_catalog_keys<E: serde::de::Error>(
    entries: &HashMap<String, ProviderDef>,
) -> Result<(), E> {
    let mut names: Vec<&String> = entries.keys().collect();
    names.sort();
    for name in names {
        if let Some(key) = CATALOG_REFUSED_KEYS
            .iter()
            .find(|key| entries[name].options.contains_key(**key))
        {
            return Err(E::custom(catalog_key_refusal(
                "the providers catalog",
                name,
                key,
            )));
        }
    }
    Ok(())
}

fn unique_entries<'de, D, T>(de: D) -> Result<HashMap<String, T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Entries<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Entries<T> {
        type Value = HashMap<String, T>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a map")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut entries = HashMap::new();
            while let Some(name) = map.next_key::<String>()? {
                if entries.contains_key(&name) {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate entry with key {name:?}"
                    )));
                }
                entries.insert(name, map.next_value()?);
            }
            Ok(entries)
        }
    }
    de.deserialize_map(Entries(std::marker::PhantomData))
}

pub fn catalog_from_str(
    text: &str,
    grammar: &super::Grammar,
) -> Result<HashMap<String, ProviderDef>, busbar_contract::yaml::Error> {
    busbar_contract::yaml::with_deserializer(text, |d| catalog(d, grammar))
}

macro_rules! provider_entry {
    ($ty:ident, $core:ident, $keys:ident, $aliases:ident) => {
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
                struct EntryVisitor;
                impl<'de> serde::de::Visitor<'de> for EntryVisitor {
                    type Value = $ty;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str(concat!("struct ", stringify!($ty)))
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        map: A,
                    ) -> Result<$ty, A::Error> {
                        let mut options = ProviderTable::new();
                        let mut authored = AuthoredProvider::default();
                        let mut entry = $core::deserialize(
                            serde::de::value::MapAccessDeserializer::new(OptionsAside {
                                inner: map,
                                keys: $keys,
                                aliases: $aliases,
                                aliased: Vec::new(),
                                options: &mut options,
                                authored: &mut authored,
                                current: None,
                            }),
                        )?;
                        entry.note_authored(authored);
                        if let Some(field) = entry.missing_field(&options) {
                            return Err(<A::Error as serde::de::Error>::missing_field(field));
                        }
                        entry.options = options;
                        Ok(entry)
                    }
                }
                struct Written($ty);
                impl<'de> Deserialize<'de> for Written {
                    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
                        de.deserialize_map(EntryVisitor).map(Written)
                    }
                }
                // Read inside a document, the document's own source context governs. An entry read
                // on its own belongs to no read, so it has no grammar: canonical references only
                // (SECRET-SHORTHAND-BOOT §3.4), never what the live axis holds now.
                busbar_contract::secret_ref::context::deserialize::<Written, _>(
                    de,
                    &busbar_contract::secret_ref::Sugars::default(),
                )
                .map(|written| written.0)
            }
        }
    };
}

provider_entry!(ProviderCfg, ProviderCfgCore, ENTRY_KEYS, NO_ALIASES);
provider_entry!(ProviderDef, ProviderDefCore, CATALOG_KEYS, CATALOG_ALIASES);
provider_entry!(ProviderDeploy, ProviderDeployCore, DEPLOY_KEYS, NO_ALIASES);

/// A form that reads every key under one spelling.
const NO_ALIASES: &[(&str, &str)] = &[];

/// The second spellings the catalog reads, each as (written, typed key): the connection library's one grammar
/// (`url` is the destination, `base_url` its second spelling), so an entry written either way is one catalog
/// entry. Writing both is refused.
const CATALOG_ALIASES: &[(&str, &str)] = &[("url", URL_ALIAS)];

const ENTRY_KEYS: &[&str] = &[
    "protocol",
    "base_url",
    "api_key",
    "health",
    "error_map",
    "path",
    "path_base",
    "token_url",
    "scope",
    "subject",
    "auth",
    "allow_metadata_hosts",
];

struct OptionsAside<'a, A> {
    inner: A,
    keys: &'static [&'static str],
    /// (written, typed key) second spellings: the written key is read as the typed one.
    aliases: &'static [(&'static str, &'static str)],
    /// The typed keys written under a second spelling, so writing both spellings is refused.
    aliased: Vec<&'static str>,
    options: &'a mut ProviderTable,
    authored: &'a mut AuthoredProvider,
    current: Option<String>,
}

impl<'de, A: serde::de::MapAccess<'de>> serde::de::MapAccess<'de> for OptionsAside<'_, A> {
    type Error = A::Error;

    fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        use serde::de::{Error, IntoDeserializer};
        loop {
            let Some(written) = self.inner.next_key::<String>()? else {
                return Ok(None);
            };
            let key = match self.aliases.iter().find(|(alias, _)| *alias == written) {
                Some((alias, typed)) => {
                    if self.authored.keys.contains(*typed) {
                        return Err(<A::Error as Error>::custom(two_spellings(alias, typed)));
                    }
                    self.aliased.push(*typed);
                    (*typed).to_owned()
                }
                None => {
                    if let Some((alias, typed)) = self
                        .aliases
                        .iter()
                        .find(|(_, typed)| *typed == written && self.aliased.contains(typed))
                    {
                        return Err(<A::Error as Error>::custom(two_spellings(alias, typed)));
                    }
                    written
                }
            };
            self.authored.keys.insert(key.clone());
            if self.keys.contains(&key.as_str()) {
                self.current = Some(key.clone());
                return seed
                    .deserialize(IntoDeserializer::<A::Error>::into_deserializer(key))
                    .map(Some);
            }
            let value = self.inner.next_value::<Value>()?;
            if self.options.insert(key.clone(), value).is_some() {
                return Err(<A::Error as Error>::custom(format!(
                    "duplicate field `{key}`"
                )));
            }
        }
    }

    fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, A::Error> {
        // Only nullable non-credential core fields need tombstones. Credential values still
        // deserialize directly through their guarded typed reader.
        let key = self.current.take().unwrap_or_default();
        if NULLABLE_PROVIDER_KEYS.contains(&key.as_str()) {
            let mut null = false;
            let value = self.inner.next_value_seed(TrackNull {
                seed,
                null: &mut null,
            })?;
            if null {
                self.authored.unset.insert(key);
            }
            Ok(value)
        } else {
            self.inner.next_value_seed(seed)
        }
    }
}

/// The refusal for an entry writing a key under both of its spellings: one destination, two answers.
fn two_spellings(alias: &str, typed: &str) -> String {
    format!("writes both `{alias}` and `{typed}`, two spellings of its one destination; keep one")
}

// Observe the outer optional field without rebuilding its value: YAML's typed errors,
// duplicate checks and source locations stay with the original deserializer.
struct TrackNull<'a, S> {
    seed: S,
    null: &'a mut bool,
}
impl<'de, S: serde::de::DeserializeSeed<'de>> serde::de::DeserializeSeed<'de> for TrackNull<'_, S> {
    type Value = S::Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, inner: D) -> Result<Self::Value, D::Error> {
        self.seed.deserialize(NullDeserializer {
            inner,
            null: self.null,
        })
    }
}
struct NullDeserializer<'a, D> {
    inner: D,
    null: &'a mut bool,
}
macro_rules! forward_value {
    ($($method:ident),+ $(,)?) => {$(
        fn $method<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            self.inner.$method(visitor)
        }
    )+};
}
impl<'de, D: serde::Deserializer<'de>> serde::Deserializer<'de> for NullDeserializer<'_, D> {
    type Error = D::Error;
    forward_value!(
        deserialize_any,
        deserialize_bool,
        deserialize_i8,
        deserialize_i16,
        deserialize_i32,
        deserialize_i64,
        deserialize_i128,
        deserialize_u8,
        deserialize_u16,
        deserialize_u32,
        deserialize_u64,
        deserialize_u128,
        deserialize_f32,
        deserialize_f64,
        deserialize_char,
        deserialize_str,
        deserialize_string,
        deserialize_bytes,
        deserialize_byte_buf,
        deserialize_unit,
        deserialize_seq,
        deserialize_map,
        deserialize_identifier,
        deserialize_ignored_any
    );
    fn deserialize_option<V: serde::de::Visitor<'de>>(
        self,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        self.inner.deserialize_option(NullVisitor {
            inner: visitor,
            null: self.null,
        })
    }
    fn deserialize_unit_struct<V: serde::de::Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        self.inner.deserialize_unit_struct(name, visitor)
    }
    fn deserialize_newtype_struct<V: serde::de::Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        self.inner.deserialize_newtype_struct(name, visitor)
    }
    fn deserialize_tuple<V: serde::de::Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        self.inner.deserialize_tuple(len, visitor)
    }
    fn deserialize_tuple_struct<V: serde::de::Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        self.inner.deserialize_tuple_struct(name, len, visitor)
    }
    fn deserialize_struct<V: serde::de::Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        self.inner.deserialize_struct(name, fields, visitor)
    }
    fn deserialize_enum<V: serde::de::Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        self.inner.deserialize_enum(name, variants, visitor)
    }
    fn is_human_readable(&self) -> bool {
        self.inner.is_human_readable()
    }
}
struct NullVisitor<'a, V> {
    inner: V,
    null: &'a mut bool,
}
impl<'de, V: serde::de::Visitor<'de>> serde::de::Visitor<'de> for NullVisitor<'_, V> {
    type Value = V::Value;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.expecting(f)
    }
    fn visit_none<E: serde::de::Error>(self) -> Result<V::Value, E> {
        *self.null = true;
        self.inner.visit_none()
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<V::Value, E> {
        *self.null = true;
        self.inner.visit_unit()
    }
    fn visit_some<D: serde::Deserializer<'de>>(self, de: D) -> Result<V::Value, D::Error> {
        self.inner.visit_some(de)
    }
}

pub fn judge_options(name: &str, provider: &ResolvedProvider) -> Result<(), String> {
    judge_table(name, &provider.table, false)
}

pub fn judge_catalog_entry(name: &str, def: &ProviderDef) -> Result<(), String> {
    judge_table(name, &with_options(def, &def.options), false)
}

fn judge_table(name: &str, table: &ProviderTable, defer_unowned: bool) -> Result<(), String> {
    let core = |k: &String| CORE_PROVIDER_KEYS.contains(&k.as_str());
    let typed = |k: &String| DEPLOY_KEYS.contains(&k.as_str()) || core(k);
    let Some(first) = table.keys().find(|k| !typed(k)) else {
        return Ok(());
    };
    match crate::plane_driver::door::judge_provider(name, table) {
        Some(judged) => judged,
        None if defer_unowned => Ok(()),
        None => Err(format!(
            "providers.{name}: unknown field `{first}`: no loaded plane speaks this provider's \
             protocol, so it takes no option"
        )),
    }
}

fn drop_unset(table: &mut ProviderTable) {
    table.retain(|_, v| !v.is_null());
    for value in table.values_mut() {
        match value {
            Value::Object(inner) => drop_unset(inner),
            Value::Array(items) => {
                for item in items {
                    if let Value::Object(inner) = item {
                        drop_unset(inner);
                    }
                }
            }
            _ => {}
        }
    }
}

fn is_str_map(value: &ProviderTable) -> bool {
    value.values().all(Value::is_string)
}

#[must_use]
pub fn merge_tables(mut catalog: ProviderTable, deployment: ProviderTable) -> ProviderTable {
    for (key, value) in deployment {
        if let (Some(Value::Object(have)), Value::Object(over)) = (catalog.get_mut(&key), &value) {
            if is_str_map(have) && is_str_map(over) {
                for (member, v) in over {
                    have.insert(member.clone(), v.clone());
                }
                continue;
            }
        }
        catalog.insert(key, value);
    }
    catalog
}

fn protocol_key() -> &'static str {
    busbar_contract::member_set::MEMBER_PROTOCOL_KEYS[0]
}

const ERROR_MAP_KEY: &str = "error_map";

impl ResolvedProvider {
    #[must_use]
    pub fn merge(def: &ProviderDef, deploy: &ProviderDeploy) -> Self {
        let optional = |key: &str| !deploy.authored.unset.contains(key);
        let mut catalog = with_options(def, &def.options);
        // A serde default is not an authored plane property or a schema default.
        if !def.authored.keys.contains(ERROR_MAP_KEY) && def.error_map.is_empty() {
            catalog.remove(ERROR_MAP_KEY);
        }
        let mut table = merge_tables(catalog, with_options(deploy, &deploy.options));
        for key in &deploy.authored.unset {
            if !CORE_PROVIDER_KEYS.contains(&key.as_str()) || key == protocol_key() {
                table.insert(key.clone(), Value::Null);
            }
        }
        // The operator's `tls: null` unsets the shipped identity: none is dialled with.
        let tls = take_tls(&mut table).filter(|_| optional(PROVIDER_TLS_KEY));
        Self {
            base_url: if optional("base_url") {
                deploy
                    .base_url
                    .clone()
                    .unwrap_or_else(|| def.base_url.clone())
            } else {
                String::new()
            },
            api_key: deploy.api_key.clone(),

            health: optional("health")
                .then(|| deploy.health.clone().or_else(|| def.health.clone()))
                .flatten(),
            path: optional("path")
                .then(|| deploy.path.clone().or_else(|| def.path.clone()))
                .flatten(),
            path_base: optional("path_base")
                .then(|| deploy.path_base.clone().or_else(|| def.path_base.clone()))
                .flatten(),
            token_url: optional("token_url")
                .then(|| deploy.token_url.clone().or_else(|| def.token_url.clone()))
                .flatten(),
            scope: optional("scope")
                .then(|| deploy.scope.clone().or_else(|| def.scope.clone()))
                .flatten(),
            subject: optional("subject")
                .then(|| deploy.subject.clone().or_else(|| def.subject.clone()))
                .flatten(),
            auth: optional("auth")
                .then(|| deploy.auth.clone().or_else(|| def.auth.clone()))
                .flatten(),

            allow_metadata_hosts: if optional("allow_metadata_hosts") {
                deploy
                    .allow_metadata_hosts
                    .clone()
                    .unwrap_or_else(|| def.allow_metadata_hosts.clone())
            } else {
                Vec::new()
            },
            tls,
            table,
        }
    }

    #[must_use]
    pub fn protocol(&self) -> &str {
        self.table
            .get(protocol_key())
            .and_then(Value::as_str)
            .unwrap_or("")
    }

    /// Whether this provider names a command destination in its merged entries.
    pub(crate) fn has_command(&self) -> bool {
        self.table
            .get(LIBRARY_COMMAND_KEY)
            .is_some_and(|command| !command.is_null())
    }

    pub fn error_map(&self) -> impl Iterator<Item = (&str, &str)> + '_ {
        self.table
            .get(ERROR_MAP_KEY)
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|m| m.iter())
            .filter_map(|(code, class)| Some((code.as_str(), class.as_str()?)))
    }
}

impl From<ProviderCfg> for ResolvedProvider {
    fn from(p: ProviderCfg) -> Self {
        let mut table = with_options(&p, &p.options);
        let tls = take_tls(&mut table);
        Self {
            base_url: p.base_url,
            api_key: p.api_key,
            health: p.health,
            path: p.path,
            path_base: p.path_base,
            token_url: p.token_url,
            scope: p.scope,
            subject: p.subject,
            auth: p.auth,
            allow_metadata_hosts: p.allow_metadata_hosts,
            tls,
            table,
        }
    }
}

struct PrintedUrl<'a>(&'a str);

impl std::fmt::Debug for PrintedUrl<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(
            &busbar_kernel_egress::trust::net::redact_userinfo(self.0),
            f,
        )
    }
}

fn printed_url(url: Option<&String>) -> Option<PrintedUrl<'_>> {
    url.map(|u| PrintedUrl(u))
}

impl std::fmt::Debug for ProviderCfg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            protocol,
            base_url,
            api_key,
            health,
            error_map,
            path,
            path_base,
            token_url,
            scope,
            subject,
            auth,
            allow_metadata_hosts,
            options,
            ..
        } = self;
        f.debug_struct("ProviderCfg")
            .field("protocol", protocol)
            .field("base_url", &PrintedUrl(base_url))
            .field("api_key", api_key)
            .field("health", health)
            .field("error_map", error_map)
            .field("path", path)
            .field("path_base", path_base)
            .field("token_url", &printed_url(token_url.as_ref()))
            .field("scope", scope)
            .field("subject", subject)
            .field("auth", auth)
            .field("allow_metadata_hosts", allow_metadata_hosts)
            .field("options", &options.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl std::fmt::Debug for ProviderDef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            protocol,
            base_url,
            error_map,
            health,
            path,
            path_base,
            token_url,
            scope,
            subject,
            auth,
            allow_metadata_hosts,
            options,
            ..
        } = self;
        f.debug_struct("ProviderDef")
            .field("protocol", protocol)
            .field("base_url", &PrintedUrl(base_url))
            .field("error_map", error_map)
            .field("health", health)
            .field("path", path)
            .field("path_base", path_base)
            .field("token_url", &printed_url(token_url.as_ref()))
            .field("scope", scope)
            .field("subject", subject)
            .field("auth", auth)
            .field("allow_metadata_hosts", allow_metadata_hosts)
            .field("options", &options.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl std::fmt::Debug for ProviderDeploy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            api_key,
            protocol,
            base_url,
            error_map,
            path,
            path_base,
            token_url,
            scope,
            subject,
            auth,
            allow_metadata_hosts,
            health,
            insecure_transport,
            options,
            ..
        } = self;
        f.debug_struct("ProviderDeploy")
            .field("api_key", api_key)
            .field("protocol", protocol)
            .field("base_url", &printed_url(base_url.as_ref()))
            .field("error_map", error_map)
            .field("path", path)
            .field("path_base", path_base)
            .field("token_url", &printed_url(token_url.as_ref()))
            .field("scope", scope)
            .field("subject", subject)
            .field("auth", auth)
            .field("allow_metadata_hosts", allow_metadata_hosts)
            .field("health", health)
            .field("insecure_transport", insecure_transport)
            .field("options", &options.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl std::fmt::Debug for ResolvedProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            base_url,
            api_key,
            health,
            path,
            path_base,
            token_url,
            scope,
            subject,
            auth,
            allow_metadata_hosts,
            tls,
            table,
        } = self;
        f.debug_struct("ResolvedProvider")
            .field("base_url", &PrintedUrl(base_url))
            .field("api_key", api_key)
            .field("health", health)
            .field("path", path)
            .field("path_base", path_base)
            .field("token_url", &printed_url(token_url.as_ref()))
            .field("scope", scope)
            .field("subject", subject)
            .field("auth", auth)
            .field("allow_metadata_hosts", allow_metadata_hosts)
            // Whether an identity is written, never its text.
            .field("tls", &tls.is_some())
            .field("table", &table.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// The catalog text an absent default providers file reads as: the empty catalog.
pub const ABSENT_CATALOG: &str = "{}\n";

/// Where a deployment's provider catalog lives, and whether the operator named that file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogLocation {
    pub path: std::path::PathBuf,
    /// `--providers` (or its env) or `providers_file:` named the file, so it must exist.
    pub named: bool,
}

/// What the catalog location holds. The loader and startup custody both take it from
/// [`CatalogLocation::read`], so an absent default file means one thing everywhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogSource {
    /// The file's authored text, normalized, migrated and published like any operator document.
    Authored(String),
    /// No file at the unnamed default location beside config.yaml: an empty catalog that is
    /// unchanged by definition. It has nothing to normalize or publish, and is never created.
    AbsentDefault,
}

impl CatalogSource {
    /// The catalog text the readers parse.
    pub fn text(&self) -> &str {
        match self {
            Self::Authored(text) => text,
            Self::AbsentDefault => ABSENT_CATALOG,
        }
    }
}

impl CatalogLocation {
    /// The override, else `providers_file:` (relative to config.yaml's directory), else the
    /// unnamed default `providers.yaml` beside config.yaml.
    pub fn select(
        config_path: &std::path::Path,
        providers_override: Option<&std::path::Path>,
        providers_file: Option<&str>,
    ) -> Self {
        let config_dir = config_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        match (providers_override, providers_file) {
            (Some(path), _) => Self {
                path: path.to_path_buf(),
                named: true,
            },
            // An absolute `providers_file` replaces the directory in `join`.
            (None, Some(file)) => Self {
                path: config_dir.join(file),
                named: true,
            },
            (None, None) => Self {
                path: config_dir.join("providers.yaml"),
                named: false,
            },
        }
    }

    /// Read the catalog. Only a NotFound at the unnamed default location is
    /// [`CatalogSource::AbsentDefault`]; a named file that is missing, or any other read failure,
    /// is refused naming the file.
    pub fn read(&self) -> Result<CatalogSource, String> {
        match std::fs::read_to_string(&self.path) {
            Ok(text) => Ok(CatalogSource::Authored(text)),
            Err(e) if !self.named && e.kind() == std::io::ErrorKind::NotFound => {
                Ok(CatalogSource::AbsentDefault)
            }
            Err(e) => Err(format!(
                "cannot read providers file '{}': {e} (set `providers_file:` in config.yaml, or --providers; \
                 an empty providers.yaml or `{{}}` is enough for a deployment that configures no provider)",
                self.path.display()
            )),
        }
    }
}

// ---- THE CONNECTION LIBRARY (ARCH-PLAN D2, D2a; DESIGN-REFINE PROVIDERS) ----
//
// `providers:` is core's generic connection library: named upstream data sources any plane may reference. Every
// question about an entry has one answer, read off the entry itself. An entry is core's connection fields
// ([`LIBRARY_CORE_KEYS`], one table for a named entry and an inline one) plus keys a plane owns, carried opaque.
// `protocol` names the owning plane: the admitted plane that declares it as a protocol word (D_PROVIDER_PROTOCOL). That
// plane's provider schema (D_PROVIDER_SCHEMA, `busbar_contract::provider_keys`) judges every plane-owned key of
// the entry, and only that plane's registrations may reference it. A registration names an entry
// (`provider: <name>`) or writes the same keys inline, which is an unnamed entry; [`resolve_connection`] serves
// both. The catalog file holds facts, the operator's document holds consent: a shipped entry is dialled only
// once the operator's `providers:` states it. Core names no plane here, and no plane-owned key.

/// The keys of a library entry that are core's: what it speaks (`protocol`, an opaque word core matches against
/// the admitted planes' declared words and never reads the meaning of), where it goes (`url`, or `base_url`, the
/// library's second spelling of it, or `command`), how core reaches and trusts it, and what the operator
/// consented to for it. The credential ([`LIBRARY_CREDENTIAL_KEY`]) and the bound auth style's own settings keys
/// are core's too: they go to the auth image, never to a plane. Every other key belongs to the owning plane.
pub const LIBRARY_CORE_KEYS: &[&str] = &[
    LIBRARY_PROTOCOL_KEY,
    "url",
    "base_url",
    LIBRARY_COMMAND_KEY,
    "auth",
    "tls",
    "allow_private",
    "insecure_transport",
    "upstream_credentials",
    "health",
    "resource",
];

/// The key a registration names its library entry by.
pub const LIBRARY_REFERENCE_KEY: &str = "provider";

/// The key naming the protocol an entry speaks, and so the plane that owns it.
pub const LIBRARY_PROTOCOL_KEY: &str = "protocol";

/// The key stating a connection's destination as a local command instead of a URL.
const LIBRARY_COMMAND_KEY: &str = "command";

/// The second spelling of `url` a library entry may use.
const URL_ALIAS: &str = "base_url";

/// The entry's credential: a secret reference core resolves and hands only to the outbound auth instance its
/// `auth` binds (a style word resolved to the declaring auth image, D_OUTBOUND_STYLE, or a configured instance).
/// Core's, never a plane's: the 1.5.5 entry format is unchanged (DESIGN-REVIEW E06-C1).
const LIBRARY_CREDENTIAL_KEY: &str = "api_key";

/// The keys a providers catalog file (`providers.yaml`, or the file `providers_file:` names) never states: the
/// credential and the operator's consent. They are written in the operator's own document only, so a catalog
/// update can never bind a credential or consent to a destination by itself.
const CATALOG_REFUSED_KEYS: &[&str] = &[
    LIBRARY_CREDENTIAL_KEY,
    "insecure_transport",
    "allow_private",
];

/// One admitted plane as the library sees it: the config block its registrations are written in (its root term),
/// the upstream protocol words it declares (D_PROVIDER_PROTOCOL) and its provider schema (D_PROVIDER_SCHEMA), if it states
/// one.
#[derive(Clone, Copy)]
pub struct LibraryPlane<'a> {
    pub block: &'a str,
    pub protocols: &'a [&'a str],
    pub schema: Option<&'a busbar_contract::provider_keys::ProviderKeys>,
}

/// Who resolves a connection: the plane whose block holds the registration, among every admitted plane.
#[derive(Clone, Copy)]
pub struct Referrer<'a> {
    pub plane: LibraryPlane<'a>,
    pub admitted: &'a [LibraryPlane<'a>],
    /// The plane's declared registration-default protocol word. Applies only to inline registrations.
    pub registration_default: Option<&'a str>,
}

/// The library a deployment reads: the catalog file's entries (facts only) and the operator's own `providers:`.
#[derive(Clone, Copy)]
pub struct Library<'a> {
    pub shipped: &'a busbar_contract::json::Map,
    pub deployed: &'a busbar_contract::json::Map,
}

impl Library<'_> {
    /// The entry `name` as the deployment sees it: the operator's `providers.<name>` laid over its shipped
    /// default ([`overlay_entry`]). `None` when the operator's document does not state it: a shipped default alone
    /// is never dialled.
    #[must_use]
    pub fn entry(&self, name: &str) -> Option<busbar_contract::json::Map> {
        use busbar_contract::json::JsonContainerTrait as _;
        let over = self.deployed.get(&name)?.as_object()?;
        let base = self.shipped.get(&name).and_then(|b| b.as_object());
        Some(overlay_entry(base, over))
    }
}

/// One resolved connection: the library entry it came from, the protocol it speaks, core's keys and the owning
/// plane's keys. No `Debug`: the core keys hold URLs and secret references.
pub struct Connection {
    /// The library entry's name; `None` for inline core fields (an unnamed entry).
    pub provider: Option<String>,
    /// The entry's protocol, the declared inline default, or the owning plane's sole protocol word.
    /// `None` only for a registration read without the admitted planes.
    pub protocol: Option<String>,
    /// Core's keys under the upstream grammar (`base_url` written as `url`), without `protocol`.
    pub core: busbar_contract::json::Map,
    /// The entry's credential reference (`api_key`), for the binding only; never a plane's.
    pub credential: Option<busbar_contract::json::Value>,
    /// The keys the bound auth style declares in its settings schema (D_STYLE_SCHEMA), handed to that auth image
    /// as the binding's settings, as an opaque settings carrier (names only in `Debug`, wiped on drop). Never a
    /// plane's.
    pub auth_settings: busbar_contract::plugin_settings::Settings,
    /// The keys the owning plane owns, as its schema accepted them. Never holds a core key.
    pub plane: busbar_contract::json::Map,
}

/// Names only: the entry and the keys present, never a URL, host or secret reference.
impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys = |m: &busbar_contract::json::Map| {
            m.iter().map(|(k, _)| k.to_owned()).collect::<Vec<_>>()
        };
        f.debug_struct("Connection")
            .field("provider", &self.provider)
            .field("protocol", &self.protocol)
            .field("core", &keys(&self.core))
            .field("credential", &self.credential.is_some())
            .field("auth_settings", &self.auth_settings.key_names())
            .field("plane", &keys(&self.plane))
            .finish()
    }
}

/// Whether `key` is one a reference may not restate: a core connection key, the credential, or a settings key of
/// the bound auth style. Each says where the entry's credential goes or how it is presented.
fn connection_key(key: &str, style_keys: &[&str]) -> bool {
    LIBRARY_CORE_KEYS.contains(&key) || key == LIBRARY_CREDENTIAL_KEY || style_keys.contains(&key)
}

/// One entry split by owner: core's keys, the credential, the binding's settings, the protocol word and the plane's
/// keys. `refused` names the entry's key path, never a value.
#[derive(Default)]
struct Split {
    core: busbar_contract::json::Map,
    plane: busbar_contract::json::Map,
    credential: Option<busbar_contract::json::Value>,
    protocol: Option<String>,
    refused: Vec<String>,
}

fn split(entry: &busbar_contract::json::Map, entry_at: &str, style_keys: &[&str]) -> Split {
    use busbar_contract::json::JsonValueTrait as _;
    let mut out = Split::default();
    for (key, value) in entry.iter() {
        if key == LIBRARY_CREDENTIAL_KEY {
            out.credential = (!value.is_null()).then(|| value.clone());
        } else if style_keys.contains(&key) {
            // The binding's settings leave through `auth_settings_of`, not through this split.
        } else if key == LIBRARY_PROTOCOL_KEY {
            match value.as_str() {
                Some(word) if !word.is_empty() => out.protocol = Some(word.to_owned()),
                _ if value.is_null() => {}
                _ => out.refused.push(format!(
                    "`{entry_at}.{LIBRARY_PROTOCOL_KEY}` must be a protocol word"
                )),
            }
        } else if key == URL_ALIAS {
            if entry.get(&"url").is_some_and(|u| !u.is_null()) && !value.is_null() {
                out.refused.push(format!(
                    "`{entry_at}` writes both `url` and `{URL_ALIAS}`, two spellings of its one destination; \
                     keep one"
                ));
            } else if !value.is_null() {
                out.core.insert(&"url", value.clone());
            }
        } else if LIBRARY_CORE_KEYS.contains(&key) {
            out.core.insert(&key, value.clone());
        } else {
            out.plane.insert(&key, value.clone());
        }
    }
    out
}

/// The entry's keys the bound auth style declares, as the opaque settings carrier the auth image is handed.
/// Err = those keys do not form a settings object.
fn auth_settings_of(
    entry: &busbar_contract::json::Map,
    style_keys: &[&str],
) -> Result<busbar_contract::plugin_settings::Settings, busbar_contract::json::Error> {
    let mut bound = busbar_contract::json::Map::new();
    for (key, value) in entry.iter() {
        if style_keys.contains(&key) {
            bound.insert(&key, value.clone());
        }
    }
    busbar_contract::json::from_value(&busbar_contract::json::Value::from(bound))
}

/// Refuses a protocol word (D_PROVIDER_PROTOCOL) that two admitted planes declare, naming the word and both planes' blocks.
/// A word belongs to one plane (`owned_word`, `judge_library` find the declarer of an entry's `protocol`), so a
/// shared word would give the entry to whichever plane is admitted first. Unlike a hook word
/// (`busbar_contract::hook_wire::words`), which is refused only when an entry uses it, this refuses at admission
/// even if no `providers:` entry or registration names the word. `planes` holds one element per admitted plane
/// image: a word a plane repeats, or states for several of its own instances, is its own and not shared.
///
/// # Errors
/// The refusal text for the first shared word in word order, its two blocks in block order.
pub fn refuse_shared_protocol_words(planes: &[LibraryPlane<'_>]) -> Result<(), String> {
    let mut declarer: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    let mut shared: Option<(&str, &str, &str)> = None;
    for plane in planes {
        for &word in plane.protocols {
            match declarer.entry(word) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(plane.block);
                }
                std::collections::btree_map::Entry::Occupied(first) => {
                    if *first.get() != plane.block && shared.is_none_or(|(w, ..)| word < w) {
                        let (low, high) = if *first.get() < plane.block {
                            (*first.get(), plane.block)
                        } else {
                            (plane.block, *first.get())
                        };
                        shared = Some((word, low, high));
                    }
                }
            }
        }
    }
    match shared {
        Some((word, first, second)) => Err(format!(
            "the protocol word `{word}` is declared by two admitted planes, the plane of `{first}` and the plane \
             of `{second}`: a word belongs to one plane, so a `providers:` entry speaking it could not be given \
             to either. Load only one of the two planes, or use a plane image that does not declare `{word}`"
        )),
        None => Ok(()),
    }
}

/// The words a plane declares, for a refusal: "`a`, `b`", or "no protocol word".
fn words(protocols: &[&str]) -> String {
    if protocols.is_empty() {
        return "no protocol word".to_owned();
    }
    protocols
        .iter()
        .map(|w| format!("`{w}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The protocol word a connection at `at` speaks, judged against who owns it: an entry stating `protocol` belongs
/// to the admitted plane declaring that word, and only that plane's registrations may reference it; an entry
/// stating none is taken by the referencing plane only when that plane declares exactly one word. Err = the
/// refusal, naming the entry, its protocol and the blocks, never a value.
fn owned_word(
    referrer: &Referrer<'_>,
    at: &str,
    entry_at: &str,
    protocol: Option<&str>,
) -> Result<String, String> {
    let plane = &referrer.plane;
    match protocol {
        Some(word) if plane.protocols.contains(&word) => Ok(word.to_owned()),
        Some(word) => match referrer
            .admitted
            .iter()
            .find(|other| other.protocols.contains(&word))
        {
            Some(owner) => Err(format!(
                "`{at}` is written in `{}`, but `{entry_at}` speaks protocol `{word}`, which the plane of \
                 `{}` declares: an entry belongs to the plane declaring its protocol, and only that plane's \
                 registrations reference it. Reference it from `{}`, or use an entry speaking one of {}",
                plane.block,
                owner.block,
                owner.block,
                words(plane.protocols)
            )),
            None => Err(format!(
                "`{entry_at}` (referenced by `{at}`) speaks protocol `{word}`, which no admitted plane \
                 declares; the plane of `{}` speaks {}",
                plane.block,
                words(plane.protocols)
            )),
        },
        None => match plane.protocols {
            [one] => Ok((*one).to_owned()),
            many => Err(format!(
                "`{entry_at}` (referenced by `{at}`) states no `{LIBRARY_PROTOCOL_KEY}`, and the plane of `{}` \
                 speaks {}: state the one it speaks",
                plane.block,
                words(many)
            )),
        },
    }
}

/// Resolve the connection a registration at `at` writes: `{provider: <name>, <plane keys>...}` names the library
/// entry the operator's document states ([`Library::entry`]), else the written keys are an unnamed entry. With a
/// `referrer` the entry's `protocol` is judged against who owns it ([`owned_word`]) and its plane-owned keys by
/// the owning plane's schema (its whole-entry table); a plane that states no schema takes no plane key. A key the
/// bound auth style declares (`style_keys`: the property names of that style's D_STYLE_SCHEMA) goes to the auth
/// image as binding settings instead, and the credential (`api_key`) stays core's: neither ever reaches a plane.
/// Without a `referrer` (a registration read before the admitted planes are known) no protocol is judged and no
/// plane key is taken. Err = every refusal, each naming `at` or the library entry, never a value.
pub fn resolve_connection(
    library: &Library<'_>,
    at: &str,
    written: &busbar_contract::json::Value,
    referrer: Option<&Referrer<'_>>,
    style_keys: &[&str],
) -> Result<Connection, Vec<String>> {
    use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _, Map};

    let mut refused = Vec::new();
    let Some(written) = written.as_object() else {
        return Err(vec![format!(
            "`{at}` must be a map: `{LIBRARY_REFERENCE_KEY}: <name>` naming a `providers:` entry, or the \
             connection's own `url:`/`command:`"
        )]);
    };
    let (provider, entry_at, mut entry) = match written.get(&LIBRARY_REFERENCE_KEY) {
        None => (None, at.to_owned(), Map::new()),
        Some(name) => {
            let Some(name) = name.as_str().filter(|n| !n.is_empty()) else {
                return Err(vec![format!(
                    "`{at}.{LIBRARY_REFERENCE_KEY}` must name a `providers:` entry"
                )]);
            };
            let Some(entry) = library.entry(name) else {
                return Err(vec![if library.shipped.get(&name).is_some() {
                    format!(
                        "`{at}.{LIBRARY_REFERENCE_KEY}` names `providers.{name}`, which only the providers \
                         catalog lists; a catalog entry is never dialled until the operator's document states \
                         it. Add `providers.{name}:` to config.yaml: `auth: <instance>` naming an `identity-providers:` \
                         instance for a credential, or `api_key: none` for none"
                    )
                } else {
                    format!(
                        "`{at}.{LIBRARY_REFERENCE_KEY}` names `providers.{name}`, which is not configured"
                    )
                }]);
            };
            // Security: the entry's credential binding belongs to its destination and its protocol. A reference
            // restating a core key (its protocol among them) could send that credential somewhere else, or
            // present it another way, so it may only add the plane's own keys.
            for (key, _) in written.iter() {
                if connection_key(key, style_keys) {
                    refused.push(format!(
                        "`{at}.{key}`: `{at}` names `providers.{name}`, which states the connection; a reference \
                         adds only its plane's keys. Change `providers.{name}`, or write the connection inline \
                         without `{LIBRARY_REFERENCE_KEY}:`"
                    ));
                }
            }
            (Some(name.to_owned()), format!("providers.{name}"), entry)
        }
    };
    for (key, value) in written.iter() {
        // A reference's restated connection keys were refused above; never let one through.
        if key == LIBRARY_REFERENCE_KEY || (provider.is_some() && connection_key(key, style_keys)) {
            continue;
        }
        entry.insert(&key, value.clone());
    }

    let mut parts = split(&entry, &entry_at, style_keys);
    refused.append(&mut parts.refused);
    // An entry another plane owns (or none does) is that refusal alone: this plane's schema is not its judge.
    let mut owned = true;
    let schema = match referrer {
        None => None,
        Some(referrer) => {
            let inline_default = if provider.is_none() {
                referrer.registration_default
            } else {
                None
            };
            match owned_word(
                referrer,
                at,
                &entry_at,
                parts.protocol.as_deref().or(inline_default),
            ) {
                Ok(word) => parts.protocol = Some(word),
                Err(why) => {
                    refused.push(why);
                    owned = false;
                }
            }
            referrer.plane.schema
        }
    };
    if owned && !parts.plane.is_empty() {
        match schema {
            Some(schema) => {
                if let Err(e) = judge_plane_keys(&schema.entry, &parts.plane) {
                    refused.push(format!("`{entry_at}` (referenced by `{at}`): {e}"));
                }
            }
            None => {
                let keys: Vec<String> = parts.plane.iter().map(|(k, _)| format!("`{k}`")).collect();
                refused.push(format!(
                    "`{entry_at}` (referenced by `{at}`): {} is not a connection key, and the plane serving \
                     `{at}` states no provider keys, so it takes none",
                    keys.join(", ")
                ));
            }
        }
    }

    // The binding's settings leave as the opaque settings carrier the auth image is handed.
    let auth_settings = auth_settings_of(&entry, style_keys);
    match auth_settings {
        Ok(auth_settings) if refused.is_empty() => Ok(Connection {
            provider,
            protocol: parts.protocol,
            core: parts.core,
            credential: parts.credential,
            auth_settings,
            plane: parts.plane,
        }),
        Ok(_) => Err(refused),
        Err(_) => {
            refused.push(format!(
                "`{entry_at}` (referenced by `{at}`): the keys its auth style declares are not a settings object"
            ));
            Err(refused)
        }
    }
}

/// Judge the operator's own entries at load: each `providers.<name>` stating a `protocol` is judged by the
/// admitted plane declaring that word, whose schema judges every plane-owned key. An entry whose protocol no
/// admitted plane declares is refused only when a registration references it (`referenced`); otherwise it is
/// inert and earns one warning line. An entry stating no protocol is judged where it is referenced (its plane is
/// the referencing one), and a catalog-only entry is never judged here: a deployment boots with any set of
/// planes, or none (ONE-PATH). Ok = the warning lines; Err = every refusal, naming the entry and key, never a
/// value.
pub fn judge_library(
    library: &Library<'_>,
    admitted: &[LibraryPlane<'_>],
    referenced: &[&str],
    style_keys: &[&str],
) -> Result<Vec<String>, Vec<String>> {
    let mut refused = Vec::new();
    let mut warnings = Vec::new();
    for (name, _) in library.deployed.iter() {
        let entry_at = format!("providers.{name}");
        let Some(entry) = library.entry(name) else {
            refused.push(format!(
                "`{entry_at}` must be a map of the connection's keys"
            ));
            continue;
        };
        let mut parts = split(&entry, &entry_at, style_keys);
        refused.append(&mut parts.refused);
        let Some(word) = parts.protocol else {
            continue;
        };
        match admitted.iter().find(|p| p.protocols.contains(&word.as_str())) {
            Some(_) if parts.plane.is_empty() => {}
            Some(owner) => match owner.schema {
                Some(schema) => {
                    if let Err(e) = judge_plane_keys(&schema.entry, &parts.plane) {
                        refused.push(format!(
                            "`{entry_at}` (protocol `{word}`, owned by the plane of `{}`): {e}",
                            owner.block
                        ));
                    }
                }
                None => {
                    let keys: Vec<String> =
                        parts.plane.iter().map(|(k, _)| format!("`{k}`")).collect();
                    refused.push(format!(
                        "`{entry_at}` (protocol `{word}`, owned by the plane of `{}`): {} is not a connection \
                         key, and that plane states no provider keys, so it takes none",
                        owner.block,
                        keys.join(", ")
                    ));
                }
            },
            None if referenced.contains(&name) => refused.push(format!(
                "`{entry_at}` speaks protocol `{word}`, which no admitted plane declares, and a registration \
                 references it; install the plane that speaks it, or remove the reference"
            )),
            None => warnings.push(format!(
                "`{entry_at}` speaks protocol `{word}`, which no admitted plane declares; it is inert until a \
                 plane speaking it is installed"
            )),
        }
    }
    if refused.is_empty() {
        Ok(warnings)
    } else {
        Err(refused)
    }
}

/// The refusal for a catalog file stating `key` in entry `name`: the credential and the consent keys are the
/// operator's document's alone. Names the file and the key, never the value.
#[must_use]
fn catalog_key_refusal(file: &str, name: &str, key: &str) -> String {
    format!(
        "{file}: `{name}.{key}`: a providers catalog states endpoints only; `api_key`, `allow_private` and \
         `insecure_transport` are written under `providers.{name}` in config.yaml"
    )
}

/// Judge a providers catalog file (`providers.yaml`, or the file `providers_file:` names): no entry states the
/// credential or a consent key ([`CATALOG_REFUSED_KEYS`]). An `http://` destination in an operator's own catalog
/// stays legal: the plaintext acceptance is written in config.yaml. Err = one refusal per key, naming the file.
pub fn judge_catalog_file(
    file: &str,
    catalog: &busbar_contract::json::Map,
) -> Result<(), Vec<String>> {
    use busbar_contract::json::JsonContainerTrait as _;
    let refused: Vec<String> = catalog
        .iter()
        .filter_map(|(name, entry)| entry.as_object().map(|entry| (name, entry)))
        .flat_map(|(name, entry)| {
            CATALOG_REFUSED_KEYS
                .iter()
                .filter(move |key| entry.get(*key).is_some())
                .map(move |key| catalog_key_refusal(file, name, key))
        })
        .collect();
    if refused.is_empty() {
        Ok(())
    } else {
        Err(refused)
    }
}

/// Judge the plane-owned keys of one library entry against the owning plane's stated `table` (its
/// D_PROVIDER_SCHEMA, neutral shapes): required keys, the unknown-key rule and each key's shape. Err = the first
/// refusal, naming the key path, never a value.
fn judge_plane_keys(
    table: &busbar_contract::provider_keys::Table,
    keys: &busbar_contract::json::Map,
) -> Result<(), String> {
    use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _, Map, Value};
    use busbar_contract::provider_keys::{Shape, Table};

    fn expected(table: &Table) -> String {
        let names: Vec<String> = table.keys.iter().map(|k| format!("`{}`", k.name)).collect();
        match names.as_slice() {
            [] => "nothing".to_owned(),
            [one] => one.clone(),
            [a, b] => format!("{a} or {b}"),
            all => format!("one of {}", all.join(", ")),
        }
    }
    fn shape(at: &str, s: &Shape, v: &Value) -> Result<(), String> {
        let bad = |what: &str| Err(format!("`{at}`: invalid type, expected {what}"));
        match s {
            Shape::Str if v.is_str() => Ok(()),
            Shape::Str => bad("a string"),
            Shape::Bool if v.is_boolean() => Ok(()),
            Shape::Bool => bad("a boolean"),
            Shape::Int if v.as_i64().is_some() => Ok(()),
            Shape::Int => bad("an integer"),
            Shape::OneOf(words) => match v.as_str() {
                Some(w) if words.iter().any(|x| x == w) => Ok(()),
                Some(w) => Err(format!(
                    "`{at}`: unknown variant `{w}`, expected one of {}",
                    words
                        .iter()
                        .map(|x| format!("`{x}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                )),
                None => bad("a string"),
            },
            Shape::StrMap => match v.as_object() {
                Some(m) if m.iter().all(|(_, x)| x.is_str()) => Ok(()),
                _ => bad("a map of string to string"),
            },
            Shape::List(inner) => match v.as_array() {
                Some(items) => items
                    .iter()
                    .enumerate()
                    .try_for_each(|(i, x)| shape(&format!("{at}[{i}]"), inner, x)),
                None => bad("a sequence"),
            },
            Shape::Table(t) => match v.as_object() {
                Some(m) => fields(at, t, m),
                None => bad("a map"),
            },
        }
    }
    fn fields(at: &str, table: &Table, m: &Map) -> Result<(), String> {
        let path = |k: &str| {
            if at.is_empty() {
                k.to_owned()
            } else {
                format!("{at}.{k}")
            }
        };
        for (name, value) in m.iter() {
            match table.keys.iter().find(|k| k.name == name) {
                Some(key) => {
                    let nullable = key.nullable.unwrap_or(!key.required);
                    if !(value.is_null() && nullable) {
                        shape(&path(name), &key.shape, value)?;
                    }
                }
                None if table.deny_unknown => {
                    return Err(format!(
                        "unknown field `{}`, expected {}",
                        path(name),
                        expected(table)
                    ))
                }
                None => {}
            }
        }
        for key in table.keys.iter().filter(|k| k.required) {
            if m.get(&key.name.as_str()).is_none() {
                return Err(format!("missing field `{}`", path(&key.name)));
            }
        }
        Ok(())
    }
    fields("", table, keys)
}

/// The library as a deployment sees it: each entry the operator's `providers:` states, laid over its shipped
/// default ([`overlay_entry`]). A shipped entry the operator's document does not state is not in it, so a catalog
/// update can never add a destination by itself (DESIGN-REFINE PROVIDERS flag 6). Generic: no key is named.
#[must_use]
pub fn overlay_library(
    defaults: &busbar_contract::json::Map,
    deployed: &busbar_contract::json::Map,
) -> busbar_contract::json::Map {
    use busbar_contract::json::{Map, Value};

    let library = Library {
        shipped: defaults,
        deployed,
    };
    let mut out = Map::new();
    for (name, over) in deployed.iter() {
        match library.entry(name) {
            Some(entry) => out.insert(&name, Value::from(entry)),
            None => out.insert(&name, over.clone()),
        };
    }
    out
}

/// One entry: the operator's `over` laid on its shipped `base` key by key. The operator's key wins, an explicit
/// `null` unsets the default, and two string-to-string maps merge member by member. Generic: no key is named.
#[must_use]
fn overlay_entry(
    base: Option<&busbar_contract::json::Map>,
    over: &busbar_contract::json::Map,
) -> busbar_contract::json::Map {
    use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _, Value};

    fn str_map(v: &Value) -> bool {
        v.as_object()
            .is_some_and(|m| m.iter().all(|(_, v)| v.is_str()))
    }
    let mut merged = base.cloned().unwrap_or_default();
    for (key, value) in over.iter() {
        if value.is_null() {
            merged.remove(&key);
            continue;
        }
        let have = merged.get(&key).cloned();
        match have {
            Some(have) if str_map(&have) && str_map(value) => {
                let mut members = have.as_object().cloned().unwrap_or_default();
                for (member, v) in value.as_object().into_iter().flat_map(|m| m.iter()) {
                    members.insert(&member, v.clone());
                }
                merged.insert(&key, Value::from(members));
            }
            _ => {
                merged.insert(&key, value.clone());
            }
        }
    }
    merged
}

#[cfg(test)]
#[path = "tests/providers_tests.rs"]
mod declared_auth_style_tests;

#[cfg(test)]
#[path = "tests/catalog_source_tests.rs"]
mod catalog_source_tests;

#[cfg(test)]
#[path = "tests/provider_library_generic.rs"]
mod provider_library_generic;
