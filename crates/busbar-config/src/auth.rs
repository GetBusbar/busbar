// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Parsing and validation of `auth:` chains (`auth.chain`, `auth.admin_auth`), role bindings, and minting policy.

use crate::load::DocExt as _;
use busbar_host::errors::Refusal;
use busbar_plugin_sdk::yaml::prelude::*;

use crate::load::{json, Settled};
use crate::Plane;

const ROLE_BINDING_INVALID: u16 = 3114;
const GRANT: &str = "allowed_";
/// Role-binding grant allowing callers to supply their own upstream key (`upstream_credentials: passthrough`).
pub const CALLER_GRANT: &str = "allow_caller_credential";
const CHAIN_INVALID: u16 = 3115;
const KEYS_CAP: &str = "max_keys_per_principal";
const GROUPS_CAP: &str = "max_auto_provisioned_groups";

/// Guarded encoded JSON settings bytes for an identity provider: redacted in `Debug` and wiped on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct SecureString(String);

impl SecureString {
    impl_one! {
        pub fn as_str(&self) -> &str { &self.0 }
        pub fn into_string(mut self) -> String { std::mem::take(&mut self.0) }
    }
}

impl std::ops::Deref for SecureString {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecureString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecureString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl std::fmt::Debug for SecureString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for SecureString {
    fn drop(&mut self) {
        drop(busbar_host::tls::Wiped::new(std::mem::take(&mut self.0)));
    }
}

/// One member of a chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Member {
    /// The built-in `anonymous`: every caller who reaches it is the anonymous principal.
    Anonymous,
    /// The built-in `keys`: the virtual keys minted through the admin API.
    Keys,
    /// An identity provider (or a module named directly): the auth plugin its module word names.
    Provider {
        /// The chain's word for it (the `identity-providers` entry name).
        name: String,
        /// The module word its plugin answers to.
        module: String,
        /// Its `settings:` as guarded JSON, a `token` reference resolved (a 1.5 provider-level `token` is the `token`
        /// setting); `None` when the entry states neither (an operator line with nothing to judge).
        settings: Option<SecureString>,
    },
}

/// One role of `auth.role_bindings`: the chain member it binds (`anonymous`, an identity provider's name), the role,
/// and its plane grants (`allowed_<term>` and the names listed).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Binding {
    pub member: String,
    pub role: String,
    pub grants: Vec<(String, Vec<String>)>,
    pub group: Option<String>,
    pub admin_scope: Option<String>,
}

/// Per-identity-provider IAM provisioning directory configuration (`identity-providers.<name>.provisioning`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provisioning {
    pub instance: String,
    pub max_subjects: u64,
    pub max_groups: u64,
    pub guard_max_deprovisions: u64,
    pub guard_window_s: u64,
}

/// The two chains.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chains {
    /// `auth.chain`. A document that states none (1.5.5's open relay, which its upgrade runs as `[anonymous]`) is
    /// `[anonymous]`; a stamped document's explicit `chain: []` is empty (boot refuses it).
    pub data: Vec<Member>,
    /// `auth.admin_auth`, in order.
    pub admin: Vec<Member>,
}

impl Settled {
    /// `auth.signing_key`: where the key-token signing secret is read from (`{env: NAME}` or `{file: PATH}`), when the
    /// document states one other than `none`. A secret module's `{module, settings}` is a [`crate::Key::Module`]; any
    /// other form is [`crate::Key::None`], which refuses boot and reload. An inline value is refused at load
    /// ([`crate::rules`]) and is never a key.
    pub fn signing_key(&self) -> Option<crate::Key> {
        let doc = self.document();
        let stated = doc.get("auth")?.get("signing_key")?;
        if stated.is_null() || stated.as_str() == Some("none") {
            return None;
        }
        Some(secret_reference(stated))
    }

    /// `auth.signing_keys_verify_only`: the secrets of a signing-key rotation in progress, each read as
    /// [`Self::signing_key`] reads its own.
    pub fn signing_keys_verify_only(&self) -> Vec<crate::Key> {
        let doc = self.document();
        doc.at_seq("auth", "signing_keys_verify_only")
            .into_iter()
            .flatten()
            .map(secret_reference)
            .collect()
    }

    /// The data and admin chains the document configures.
    pub fn chains(&self) -> Chains {
        self.chains_with_operators(&[])
    }

    /// The data and admin chains, defaulting an omitted `auth.admin_auth` to `[<operator>, "keys"]`
    /// (or `["keys"]` when no operator module is admitted).
    pub fn chains_with_operators(&self, operator_modules: &[&str]) -> Chains {
        let doc = self.document();
        let auth = doc.get("auth");
        let providers = doc.get("identity-providers");
        let chain = |key: &str| -> Vec<Member> {
            let words = auth
                .and_then(|a| a.get(key))
                .and_then(Value::as_sequence)
                .into_iter()
                .flatten()
                .filter_map(chain_word);
            words.map(|word| member(word, providers)).collect()
        };
        let mut data = chain("chain");
        let chain_written = doc.get("config_version").is_some()
            && auth
                .and_then(|a| a.get("chain"))
                .is_some_and(|v| !v.is_null());
        if data.is_empty() && !chain_written {
            data.push(Member::Anonymous);
        }
        let admin_written = auth
            .and_then(|a| a.get("admin_auth"))
            .is_some_and(|v| !v.is_null());
        let admin = if admin_written {
            chain("admin_auth")
        } else {
            let mut default_admin = Vec::new();
            let configured_op = providers
                .and_then(Value::as_mapping)
                .into_iter()
                .flatten()
                .find_map(|(name, entry)| {
                    let name = name.as_str()?;
                    let module = entry.str_of("module").unwrap_or(name).trim();
                    operator_modules.contains(&module).then_some(name)
                });
            if let Some(op) = configured_op.or_else(|| operator_modules.first().copied()) {
                default_admin.push(member(op, providers));
            }
            default_admin.push(Member::Keys);
            default_admin
        };
        Chains { data, admin }
    }

    /// Every `identity-providers.<name>.provisioning` block configured in the document.
    pub fn provisioning(&self) -> Vec<Provisioning> {
        self.named("identity-providers", |name, entry| {
            let prov = entry
                .get("provisioning")
                .filter(|v| !v.is_null() && v.as_bool() != Some(false))?;
            if !prov.bool_of("enabled").unwrap_or(true) {
                return None;
            }
            let u = |v: Option<&Value>, k: &str, d| {
                v.and_then(|m| m.get(k))
                    .and_then(Value::as_u64)
                    .unwrap_or(d)
            };
            let guard = prov.get("mass_deprovision_guard");
            Some(Provisioning {
                instance: name.to_owned(),
                max_subjects: u(Some(prov), "max_subjects", 100_000),
                max_groups: u(Some(prov), "max_groups", 10_000),
                guard_max_deprovisions: u(guard, "max_deprovisions", 0),
                guard_window_s: u(guard, "window_secs", 3600),
            })
        })
    }

    /// Checks that a data chain containing `keys` has an admin path capable of minting virtual keys.
    pub fn judge_mint_path(&self, operator_modules: &[&str]) -> Vec<String> {
        let doc = self.document();
        let written = doc.at_seq("auth", "admin_auth");
        if written.is_some_and(|names| names.iter().all(|n| chain_word(n).is_none())) {
            return vec![Refusal::new(
                CHAIN_INVALID,
                "auth.admin_auth is empty, so no admin credential would be admitted",
            )
            .to_string()];
        }
        let chains = self.chains_with_operators(operator_modules);
        if !chains.data.contains(&Member::Keys) {
            return Vec::new();
        }
        let default_op = operator_modules.first().copied().unwrap_or("operator");
        let bindings = self.bindings();
        let named = self.verb_bindings();
        let granted = |name: &str| {
            let mut of_member = bindings.iter().filter(|b| b.member == name);
            let mints = |(m, _, verbs): &(String, String, Vec<String>)| {
                m == name && verbs.iter().any(|v| v == "post_keys")
            };
            of_member.any(|b| b.admin_scope.as_deref() == Some("full")) || named.iter().any(mints)
        };
        let usable = chains.admin.iter().any(|member| {
            let Member::Provider { name, module, .. } = member else {
                return false;
            };
            let entry = doc.path("identity-providers", name);
            let stated = |key: &str| entry.and_then(|e| e.get(key));
            if operator_modules.contains(&module.trim()) {
                stated("settings").is_some_and(|s| !s.pairs().is_empty())
                    || stated("token").is_some_and(|t| !t.is_null())
            } else {
                let ceiling = stated("max_admin_scope").and_then(Value::as_str);
                ceiling.map(str::trim) == Some("full") && granted(name)
            }
        });
        if usable {
            return Vec::new();
        }
        let text = format!(
            "auth.chain names the built-in `keys` verifier, but no admin credential can mint a key, so the data plane \
             would reject every request. Either name `{default_op}` in auth.admin_auth with its `settings` in config.yaml, or \
             define an admin provider with `max_admin_scope: full` whose role bindings grant `admin_scope: full`, or \
             remove `keys` from auth.chain."
        );
        vec![Refusal::new(CHAIN_INVALID, text).to_string()]
    }

    /// Whether `auth.require_if_match: true` requires `If-Match` on admin config writes.
    pub fn require_if_match(&self) -> bool {
        let doc = self.document();
        doc.at_bool("auth", "require_if_match") == Some(true)
    }

    /// `auth.unknown_key_refresh_s`: the least seconds between two KEYS_STALE refreshes of one auth instance (30).
    pub fn unknown_key_refresh_s(&self) -> u64 {
        self.document()
            .at_u64("auth", "unknown_key_refresh_s")
            .unwrap_or(30)
    }

    /// Per-identity-provider `max_admin_scope` ceilings (`"full"` or `"read-only"`, default `"read-only"`).
    pub fn admin_idp_max_scopes(&self) -> Vec<(String, String)> {
        let doc = self.document();
        doc.map_of("identity-providers")
            .into_iter()
            .flatten()
            .filter_map(|(name, entry)| {
                let scope = match entry.str_of("max_admin_scope").map(str::trim) {
                    Some("full") => "full",
                    _ => "read-only",
                };
                Some((name.as_str()?.to_owned(), scope.to_owned()))
            })
            .collect()
    }

    /// `auth.role_bindings`: one entry per role of each chain member, with the plane grants it states (each
    /// `allowed_<term>` field and the names its list holds; a field that is not a list holds none), in config order.
    pub fn bindings(&self) -> Vec<Binding> {
        let doc = self.document();
        let bindings = doc.at_map("auth", "role_bindings");
        let mut out = Vec::new();
        for (member, roles) in bindings.into_iter().flatten() {
            let Some(member) = member.as_str() else {
                continue;
            };
            for (role, binding) in roles.pairs() {
                let grants = binding
                    .pairs()
                    .iter()
                    .filter_map(|(field, list)| {
                        let field = field
                            .as_str()
                            .filter(|f| f.starts_with(GRANT) || *f == CALLER_GRANT)?;
                        let names: Vec<String> = list
                            .items()
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect();
                        Some((field.to_owned(), names))
                    })
                    .collect();
                let group = binding
                    .str_of("group")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let admin_scope = binding
                    .str_of("admin_scope")
                    .map(str::trim)
                    .filter(|s| matches!(*s, "read-only" | "full"))
                    .map(str::to_owned);
                // `verbs: "*"` is every verb, exactly `admin_scope: full`.
                let every_verb = binding.str_of("verbs").map(str::trim) == Some("*");
                let admin_scope = if every_verb {
                    Some("full".to_owned())
                } else {
                    admin_scope
                };
                out.push(Binding {
                    member: member.to_owned(),
                    role: role.as_str().unwrap_or_default().to_owned(),
                    grants,
                    group,
                    admin_scope,
                });
            }
        }
        out
    }

    impl_one! {
        /// The admin operations each role is granted by name: `(provider, role, verbs)` for every binding whose `verbs:`
        /// is a list (`"*"` is read by [`Self::bindings`] as the `full` scope).
        pub fn verb_bindings(&self) -> Vec<(String, String, Vec<String>)> { let doc = self.document(); let mut out = Vec::new(); for (member, roles) in doc.at_map("auth", "role_bindings").into_iter().flatten() { for (role, binding) in roles.pairs() { let (Some(member), Some(role)) = (member.as_str(), role.as_str()) else { continue; }; if let Some(verbs) = binding.seq_of("verbs") { let verbs = verbs.iter().filter_map(Value::as_str); out.push((member.to_owned(), role.to_owned(), verbs.map(str::to_owned).collect(),)); } } } out }
        /// Refuses a `role_bindings.<provider>.<role>.verbs` that is neither `"*"` nor a list of `known` admin operations.
        pub fn judge_verbs(&self, known: impl Fn(&str) -> bool) -> Vec<String> { let doc = self.document(); let mut out = Vec::new(); for (module, roles) in doc.at_map("auth", "role_bindings").into_iter().flatten() { let module = module.as_str().unwrap_or_default(); for (role, binding) in roles.pairs() { let Some(verbs) = binding.get("verbs").filter(|v| !v.is_null()) else { continue; }; let at = format!("role_bindings.{module}.{}.verbs", role.as_str().unwrap_or_default()); let mut refuse = |why: String| { out.push(Refusal::new(ROLE_BINDING_INVALID, why).to_string()); }; if verbs.as_str().map(str::trim) == Some("*") { continue; }; if !crate::load::all_text(verbs) { refuse(format!("{at} must be \"*\" or a list of admin operation names, such as [get_keys, post_keys]")); continue; } for verb in verbs.items().iter().filter_map(Value::as_str) { if !known(verb) { refuse(format!("{at} names `{verb}`, which is no admin operation; use the operation names of the admin API")); } } } } out }
    }

    /// The anti-sprawl caps `(limits.max_keys_per_principal, limits.max_auto_provisioned_groups)`, `0` when unlimited.
    pub fn sprawl_caps(&self) -> (u64, u64) {
        let doc = self.document();
        let cap = |key: &str| doc.at_u64("limits", key).unwrap_or(0);
        (cap(KEYS_CAP), cap(GROUPS_CAP))
    }

    impl_one! {
        /// Refuses an anti-sprawl cap that is no whole number: read as absent, it would cap nothing.
        pub fn judge_sprawl_caps(&self) -> Vec<String> { let doc = self.document(); [KEYS_CAP, GROUPS_CAP].into_iter().filter(|key| { doc.path("limits", key).is_some_and(|v| !v.is_null() && v.as_u64().is_none()) }).map(|key| format!("limits.{key} must be a whole number (0: unlimited)")).collect() }
    }

    /// Validates that every `role_bindings.<module>.<role>.allowed_<term>` field names a loaded plane term.
    pub fn judge_bindings(&self, planes: &[Plane]) -> Vec<String> {
        let doc = self.document();
        let bindings = doc.at_map("auth", "role_bindings");
        let mut out = Vec::new();
        for (module, roles) in bindings.into_iter().flatten() {
            let module = module.as_str().unwrap_or_default();
            for (role, binding) in roles.pairs() {
                let role = role.as_str().unwrap_or_default();
                for (field, _) in binding.pairs() {
                    let Some(field) = field.as_str() else {
                        continue;
                    };
                    let Some(term) = field.strip_prefix(GRANT) else {
                        continue;
                    };
                    if planes.iter().any(|plane| plane.term == term) {
                        continue;
                    }
                    let text = format!(
                        "role_bindings.{module}.{role}.{field} names no loaded plane's grant: a plane grant is \
                         `allowed_<root term>`, the root term exactly as the plane declares it; remove it, or \
                         install the plane it names"
                    );
                    out.push(Refusal::new(ROLE_BINDING_INVALID, text).to_string());
                }
            }
        }
        out
    }
}

impl_one! {
    /// The word a chain entry names its member by: its text, or the one key of `{module: WORD}`.
    fn chain_word(entry: &Value) -> Option<&str> { entry.as_str().or_else(|| match entry.as_mapping()?.as_slice() { [(key, word)] if key.as_str() == Some("module") => word.as_str(), _ => None }) }
    /// Refuses a chain that is no list, and every entry of one that names no member: none is silently skipped.
    pub(crate) fn judge_shapes(doc: &Value, out: &mut Vec<String>) {
        let mut refuse = |text: String| out.push(Refusal::new(CHAIN_INVALID, text).to_string());
        for key in ["chain", "admin_auth"] {
            let Some(chain) = doc.path("auth", key).filter(|v| !v.is_null()) else { continue; };
            if !chain.is_sequence() { refuse(format!("auth.{key} must be a list of identity provider names")); }
            for (at, _) in chain.items().iter().enumerate().filter(|(_, e)| chain_word(e).is_none()) { refuse(format!("auth.{key}[{at}] names no identity provider: write its name as text")); }
        }
    }
    /// Refuses a role binding core would read as another one: a role that is not text, or a group `groups:` does not define.
    fn judge_roles(doc: &Value, out: &mut Vec<String>) {
        let mut refuse = |text: String| out.push(Refusal::new(ROLE_BINDING_INVALID, text).to_string());
        for (module, roles) in doc.at_map("auth", "role_bindings").into_iter().flatten() {
            let module = module.as_str().unwrap_or_default();
            for (role, binding) in roles.pairs() {
                let Some(role) = role.as_str() else { refuse(format!("role_bindings.{module} has a role name that is not text; quote it")); continue; };
                let group = binding.str_of("group").map(str::trim).filter(|g| !g.is_empty() && doc.path("groups", g).is_none());
                if let Some(group) = group { refuse(format!("role_bindings.{module}.{role} names group '{group}', which does not exist: define it under `groups:`")); }
            }
        }
    }
    /// Refuses an enabled delegated mint with no lifetime or nobody to use it, and more than two verify-only keys.
    fn judge_delegation(doc: &Value, out: &mut Vec<String>) {
        let auth = |key: &str| doc.path("auth", key).filter(|v| !v.is_null());
        if let Some(mint) = auth("policy").and_then(|p| p.get("delegated_mint")).filter(|m| m.bool_of("enabled") == Some(true)) {
            if mint.get("max_ttl").is_none() { out.push("auth.policy.delegated_mint.max_ttl is required when `enabled: true`".into()); }
            let named = |v: &Value| !v.items().is_empty() || !v.pairs().is_empty();
            if !mint.get("principals").into_iter().flat_map(|p| p.pairs()).any(|(_, who)| named(who)) { out.push("auth.policy.delegated_mint.principals names nobody, so nobody could delegate: list `groups`, `labels` or `ids`".into()); }
        }
        if auth("signing_keys_verify_only").is_some_and(|old| !old.is_sequence() || old.items().len() > 2) { out.push("auth.signing_keys_verify_only must be a list of at most two secret references".into()); }
    }
}

/// The chain member `word` names: a built-in, else its `identity-providers` entry (or the module itself).
fn member(word: &str, providers: Option<&Value>) -> Member {
    match word {
        "anonymous" => Member::Anonymous,
        "keys" => Member::Keys,
        _ => {
            let entry = providers.and_then(|p| p.get(word));
            let module = entry
                .and_then(|e| e.get("module"))
                .and_then(Value::as_str)
                .unwrap_or(word);
            let stated = |key: &str| entry.and_then(|e| e.get(key)).filter(|v| !v.is_null());
            let settings = match (stated("settings"), stated("token")) {
                (Some(Value::Map(pairs)), token) => {
                    let mut out = String::from("{");
                    for (n, (key, value)) in pairs.iter().enumerate() {
                        if n > 0 {
                            out.push(',');
                        }
                        json(key, &mut out);
                        out.push(':');
                        match key.as_str() {
                            Some("token") => reference(value, &mut out),
                            _ => json(value, &mut out),
                        }
                    }
                    if let Some(token) = token.filter(|_| !pairs.contains_key("token")) {
                        out.push_str(if pairs.is_empty() { "" } else { "," });
                        out.push_str(r#""token":"#);
                        reference(token, &mut out);
                    }
                    out.push('}');
                    Some(SecureString::from(out))
                }
                (Some(value), _) => {
                    let mut out = String::new();
                    json(value, &mut out);
                    Some(SecureString::from(out))
                }
                // A 1.5 operator line: the provider's own `token` (a literal or a secret reference) is the
                // plugin's `token` setting, which the plugin converts at open.
                (None, Some(token)) => {
                    let mut out = String::from(r#"{"token":"#);
                    reference(token, &mut out);
                    out.push('}');
                    Some(SecureString::from(out))
                }
                (None, None) => None,
            };
            Member::Provider {
                name: word.to_owned(),
                module: module.to_owned(),
                settings,
            }
        }
    }
}

/// A secret reference at a setting the plugin reads resolved (`{ env: VAR }`, `{ file: PATH }`) as JSON: the
/// resolved text, or the reference as written when it does not resolve (the plugin refuses it at open). Any other
/// value is written as it is.
fn reference(value: &Value, out: &mut String) {
    match crate::load::env_or_file(value).and_then(|key| key.value()) {
        Some(text) => json(&Value::Text(text), out),
        None => json(value, out),
    }
}

/// Self-serve (`POST /auth/token`) and delegated (`POST /auth/delegate`) minting policy settings.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Minting {
    pub self_mint: Option<bool>,
    pub max_ttl_secs: Option<u64>,
    pub key_ttl_secs: Option<u64>,
    pub delegated: Option<Delegated>,
    /// Role binding `(member, role, group)` tuples used to place personal groups under their team.
    pub teams: Vec<(String, String, String)>,
    pub binding_modes: Option<Vec<String>>,
    pub ceilings: Vec<(String, Ceiling)>,
    pub public_url: Option<String>,
}

impl std::fmt::Debug for Minting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Minting")
            .field("self_mint", &self.self_mint)
            .field("max_ttl_secs", &self.max_ttl_secs)
            .field("key_ttl_secs", &self.key_ttl_secs)
            .field("delegated", &self.delegated)
            .field(
                "public_url",
                &self
                    .public_url
                    .as_deref()
                    .map(busbar_host::image::fetch::printable_url),
            )
            .finish()
    }
}

/// Per-role mint ceiling (`auth.policy.mint_ceilings.<role>`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ceiling {
    pub max_ttl_secs: Option<u64>,
    pub binding_modes: Option<Vec<String>>,
    pub grants: Vec<(String, Vec<String>)>,
}

/// Resolved `auth.policy.delegated_mint` settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Delegated {
    /// `principals`: who may delegate (listed by id, in a listed group, or carrying every listed label).
    pub ids: Vec<String>,
    pub groups: Vec<String>,
    pub labels: Vec<(String, String)>,
    /// `instances`: plane instance names authorized to issue/revoke delegated credentials via `CREDENTIAL`.
    pub instances: Vec<String>,
    pub max_ttl_secs: u64,
    /// The longest chain, the new token included.
    pub max_depth: u32,
    pub require_ceiling: bool,
    /// `rate.max` mints per root key per `rate.window`, per node.
    pub rate_max: u32,
    pub rate_window_secs: u64,
}

impl Settled {
    /// The member sets of plane `term`'s block whose members are `upstream_credentials: passthrough` (the set's own
    /// word, else the block's default): their callers bring their own upstream key.
    pub fn passthrough_sets(&self, term: &str) -> Vec<String> {
        let doc = self.document();
        let Some(block) = doc.get(term) else {
            return Vec::new();
        };
        fn mode(entry: &Value) -> Option<&str> {
            entry.str_of("upstream_credentials")
        }
        let default = mode(block);
        block
            .pairs()
            .iter()
            .filter(|(_, entry)| entry.seq_of("members").is_some())
            .filter(|(_, entry)| mode(entry).or(default) == Some("passthrough"))
            .filter_map(|(name, _)| name.as_str().map(str::to_owned))
            .collect()
    }

    /// Every member set a role binding's `allow_caller_credential` names (`*` included), in config order.
    pub fn caller_grants(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for binding in self.bindings() {
            let grants = binding.grants.iter();
            for (_, names) in grants.filter(|(field, _)| field == CALLER_GRANT) {
                for name in names {
                    if !out.contains(name) {
                        out.push(name.clone());
                    }
                }
            }
        }
        out
    }

    /// Returns the authored `identity-providers.<name>` entry, if defined.
    pub fn identity_provider(&self, name: &str) -> Option<Member> {
        let doc = self.document();
        let providers = doc.get("identity-providers");
        providers?.get(name)?;
        Some(member(name, providers))
    }

    /// Each identity provider's `issued_kinds`: the core-issued credential kinds the operator grants it.
    pub fn issued_kinds(&self) -> Vec<(String, Vec<String>)> {
        let doc = self.document();
        let providers = doc.map_of("identity-providers");
        providers
            .into_iter()
            .flatten()
            .filter_map(|(name, entry)| {
                let kinds: Vec<String> = entry
                    .seq_of("issued_kinds")?
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                Some((name.as_str()?.to_owned(), kinds))
            })
            .collect()
    }

    /// What the self-serve and delegated mints read.
    pub fn minting(&self) -> Minting {
        let doc = self.document();
        let auth = doc.get("auth");
        let policy = auth.and_then(|a| a.get("policy"));
        let secs = |value: Option<&Value>| {
            value
                .and_then(Value::as_str)
                .and_then(|s| busbar_plugin_sdk::duration::parse_duration_secs(s).ok())
        };
        let bound = self.bindings().into_iter().filter(|b| !b.role.is_empty());
        let teams = bound.filter_map(|b| Some((b.member, b.role, b.group?)));
        let texts = |value: Option<&Value>| -> Option<Vec<String>> {
            Some(
                value?
                    .as_sequence()?
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
            )
        };
        let ceilings = policy
            .and_then(|p| p.get("mint_ceilings"))
            .and_then(Value::as_mapping)
            .into_iter()
            .flatten()
            .filter_map(|(role, ceiling)| {
                let grants = ceiling
                    .pairs()
                    .iter()
                    .filter_map(|(field, list)| {
                        let field = field
                            .as_str()
                            .filter(|f| f.starts_with(GRANT) || *f == CALLER_GRANT)?;
                        Some((field.to_owned(), texts(Some(list))?))
                    })
                    .collect();
                let ceiling = Ceiling {
                    max_ttl_secs: secs(ceiling.get("max_ttl")),
                    binding_modes: texts(ceiling.get("binding_modes")),
                    grants,
                };
                Some((role.as_str()?.to_owned(), ceiling))
            })
            .collect();
        Minting {
            self_mint: policy
                .and_then(|p| p.get("self_mint"))
                .and_then(Value::as_bool),
            max_ttl_secs: secs(policy.and_then(|p| p.get("max_ttl"))),
            key_ttl_secs: secs(auth.and_then(|a| a.get("key_ttl"))),
            delegated: policy
                .and_then(|p| p.get("delegated_mint"))
                .and_then(delegated),
            teams: teams.collect(),
            binding_modes: texts(policy.and_then(|p| p.get("binding_modes"))),
            ceilings,
            public_url: self.public_url(),
        }
    }
}

/// Validates `auth.key_ttl`, `auth.policy.max_ttl`, and `auth.policy.delegated_mint` ranges.
pub(crate) fn judge_durations(doc: &Value, out: &mut Vec<String>) {
    const YEARS: u64 = 10 * 365 * 86_400;
    let at = |path: &str| path.split('.').try_fold(doc, |v, k| v.get(k));
    for (key, least, most) in [
        ("auth.key_ttl", 0, YEARS),
        ("auth.policy.max_ttl", 0, YEARS),
        ("auth.policy.delegated_mint.max_ttl", 1, 86_400),
        ("auth.policy.delegated_mint.rate.window", 1, YEARS),
    ] {
        let secs = at(key).map(|v| {
            busbar_plugin_sdk::duration::parse_duration_secs(v.as_str().unwrap_or_default())
        });
        if secs.is_some_and(|s| !s.is_ok_and(|s| (least..=most).contains(&s))) {
            out.push(format!(
                "{key} must be a duration such as 1h (<n><s|m|h|d>) from {least}s to {most}s"
            ));
        }
    }
    let depth = at("auth.policy.delegated_mint.max_depth");
    if depth.is_some_and(|v| !v.as_u64().is_some_and(|n| (1..=3).contains(&n))) {
        out.push("auth.policy.delegated_mint.max_depth must be 1 to 3".into());
    }
    if let Some(policy) = at("auth.policy") {
        judge_policy(policy, out);
    }
    judge_delegation(doc, out);
    judge_roles(doc, out);
}

impl_one! {
    /// Refuses a mint ceiling, binding mode list or delegation label [`Settled::minting`] would drop: a dropped one widens what may be minted.
    fn judge_policy(policy: &Value, out: &mut Vec<String>) { let all_text = crate::load::all_text; if policy.get("binding_modes").is_some_and(|v| !all_text(v)) { out.push("auth.policy.binding_modes must be a list of text".into()); } let labels = policy.path("delegated_mint", "principals").and_then(|p| p.get("labels")).filter(|v| !v.is_null()); if labels.is_some_and(|l| !l.is_mapping() || l.pairs().iter().any(|(k, v)| k.as_str().is_none() || v.as_str().is_none())) { out.push("auth.policy.delegated_mint.principals.labels must map names to text; quote numbers and booleans".into()); }; if let Some(block) = policy.get("mint_ceilings").filter(|v| !v.is_null()) { judge_ceilings("auth.policy.mint_ceilings", block, out); } }
    fn judge_ceilings(at: &str, block: &Value, out: &mut Vec<String>) { if !block.is_mapping() { out.push(format!("{at} must map each role to its ceiling")); } for (role, ceiling) in block.pairs() { let Some(role) = role.as_str() else { out.push(format!("{at}: a role name must be text; quote it")); continue; }; if !ceiling.is_mapping() { out.push(format!("{at}.{role} must be a mapping")); } for (field, v) in ceiling.pairs() { let field = field.as_str().unwrap_or_default(); let listed = field == "binding_modes" || field == CALLER_GRANT || field.starts_with(GRANT); if listed && !crate::load::all_text(v) { out.push(format!("{at}.{role}.{field} must be a list of text")); }; if field == "max_ttl" && v.as_str().is_none_or(|s| busbar_plugin_sdk::duration::parse_duration_secs(s).is_err()) { out.push(format!("{at}.{role}.max_ttl must be a duration such as 1h (<n><s|m|h|d>)")); } } } }
}

fn delegated(block: &Value) -> Option<Delegated> {
    if block.bool_of("enabled") != Some(true) {
        return None;
    }
    let secs = |s: &str| busbar_plugin_sdk::duration::parse_duration_secs(s).ok();
    let principals = block.get("principals");
    let texts = |name: &str| -> Vec<String> {
        principals
            .and_then(|p| p.get(name))
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    };
    let labels = principals
        .and_then(|p| p.get("labels"))
        .and_then(Value::as_mapping)
        .into_iter()
        .flatten()
        .filter_map(|(name, value)| Some((name.as_str()?.to_owned(), value.as_str()?.to_owned())))
        .collect();
    let instances = block
        .map_of("instances")
        .into_iter()
        .flatten()
        .filter_map(|(name, _)| name.as_str().map(str::to_owned))
        .collect();
    let rate = block.get("rate");
    let u32_of = |v: Option<&Value>, d| {
        v.and_then(Value::as_u64)
            .map_or(Some(d), |n| u32::try_from(n).ok())
    };
    Some(Delegated {
        ids: texts("ids"),
        groups: texts("groups"),
        labels,
        instances,
        max_ttl_secs: block.str_of("max_ttl").and_then(secs)?,
        max_depth: u32_of(block.get("max_depth"), 1)?,
        require_ceiling: block.bool_of("require_ceiling").unwrap_or(false),
        rate_max: u32_of(rate.and_then(|r| r.get("max")), 10)?,
        rate_window_secs: rate
            .and_then(|r| r.get("window"))
            .and_then(Value::as_str)
            .map_or(Some(60), secs)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settled(text: &str) -> Settled {
        crate::load::read(text).expect("settles")
    }

    #[test]
    fn the_chains_name_their_members_and_an_absent_data_chain_is_anonymous() {
        let chains = settled(
            "config_version: 1\nidentity-providers:\n  admin-tokens:\n    module: admin-tokens\n    settings: { sha256: \"ab\" }\n\
             auth:\n  chain: [keys, anonymous]\n  admin_auth: [admin-tokens, keys]\n",
        )
        .chains();
        assert_eq!(chains.data, [Member::Keys, Member::Anonymous]);
        assert_eq!(
            chains.admin,
            [
                Member::Provider {
                    name: "admin-tokens".into(),
                    module: "admin-tokens".into(),
                    settings: Some(r#"{"sha256":"ab"}"#.into()),
                },
                Member::Keys
            ]
        );
        let open = settled("config_version: 1\nlisten: x\n").chains();
        assert_eq!(open.data, [Member::Anonymous]);
        assert_eq!(open.admin, [Member::Keys]);
        let with_op =
            settled("config_version: 1\nlisten: x\n").chains_with_operators(&["admin-tokens"]);
        assert_eq!(
            with_op.admin,
            [
                Member::Provider {
                    name: "admin-tokens".into(),
                    module: "admin-tokens".into(),
                    settings: None,
                },
                Member::Keys,
            ]
        );
    }

    #[test]
    fn non_string_data_auth_chain_does_not_fall_back_to_anonymous() {
        let numeric = settled("config_version: 1\nauth:\n  chain: [123]\n").chains();
        assert!(numeric.data.is_empty(), "{:?}", numeric.data);
        let scalar = settled("config_version: 1\nauth:\n  chain: keys\n").chains();
        assert!(scalar.data.is_empty(), "{:?}", scalar.data);
    }

    #[test]
    fn a_1_5_operator_token_is_the_token_setting_and_an_operator_line_with_nothing_is_none() {
        let path =
            std::env::temp_dir().join(format!("busbar-config-auth-token-{}", std::process::id()));
        std::fs::write(&path, "from-a-file\n").expect("write the token file");
        let doc = format!(
            "config_version: 1\nidentity-providers:\n  literal: {{ module: admin-tokens, token: op }}\n  \
             filed: {{ module: admin-tokens, settings: {{ token: {{ file: \"{}\" }} }} }}\n  \
             bare: {{ module: admin-tokens }}\nauth:\n  chain: []\n  admin_auth: [literal, filed, bare]\n",
            path.display()
        );
        let chains = settled(&doc).chains();
        let _ = std::fs::remove_file(&path);
        let settings: Vec<Option<&str>> = chains
            .admin
            .iter()
            .map(|member| match member {
                Member::Provider { settings, .. } => settings.as_deref(),
                _ => Some("not a provider"),
            })
            .collect();
        assert_eq!(
            settings,
            [
                Some(r#"{"token":"op"}"#),
                Some(r#"{"token":"from-a-file"}"#),
                None
            ]
        );
        assert!(chains.data.is_empty(), "a stamped `chain: []` stays empty");
    }

    #[test]
    fn a_keys_chain_needs_an_admin_credential_that_can_mint() {
        let ops = ["admin-tokens", "busbar-auth-admin-tokens"];
        let judge = |doc: &str| settled(&format!("config_version: 1\n{doc}")).judge_mint_path(&ops);
        let refused = judge("auth:\n  chain: [keys]\n");
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].contains("BUSBAR-3115"), "{}", refused[0]);
        assert!(refused[0].contains("no admin credential can mint a key"));
        let operator = "identity-providers:\n  admin-tokens: { module: admin-tokens, settings: { sha256: \"ab\" } }\n";
        assert!(judge(&format!("{operator}auth:\n  chain: [keys]\n")).is_empty());
        assert!(judge(&format!(
            "{operator}auth:\n  chain: [keys]\n  admin_auth: [admin-tokens]\n"
        ))
        .is_empty());
        assert!(
            judge("identity-providers:\n  admin-tokens: { module: admin-tokens, token: t }\nauth:\n  chain: [keys]\n")
                .is_empty(),
            "a 1.5 operator token can mint"
        );
        assert!(judge("auth:\n  chain: [anonymous]\n").is_empty());
    }

    #[test]
    fn a_grant_naming_no_loaded_plane_is_refused_by_name() {
        let planes = [Plane {
            term: "tools".into(),
            ..Plane::default()
        }];
        let doc = "config_version: 1\nauth:\n  role_bindings:\n    anonymous:\n      \"*\": { allowed_tools: [a], allowed_tool: [b], group: g }\n";
        let refused = settled(doc).judge_bindings(&planes);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].contains("BUSBAR-3114"), "{}", refused[0]);
        assert!(
            refused[0].contains("role_bindings.anonymous.*.allowed_tool "),
            "{}",
            refused[0]
        );
    }

    #[test]
    fn fix1_only_a_credential_of_the_admin_chain_can_mint() {
        let ops = ["admin-tokens", "busbar-auth-admin-tokens"];
        let judge = |doc: &str| settled(&format!("config_version: 1\n{doc}")).judge_mint_path(&ops);
        let operator =
            "identity-providers:\n  root: { module: admin-tokens, settings: { sha256: \"ab\" } }\n";
        for refused in [
            format!("{operator}auth:\n  chain: [keys]\n  admin_auth: [keys]\n"),
            "identity-providers:\n  corp: { module: oidc, max_admin_scope: full }\nauth:\n  chain: [keys]\n  \
             admin_auth: [keys]\n"
                .to_owned(),
            "identity-providers:\n  root: { module: admin-tokens, settings: {} }\nauth:\n  chain: [keys]\n  \
             admin_auth: [root, keys]\n"
                .to_owned(),
        ] {
            assert_eq!(judge(&refused).len(), 1, "{refused}");
        }
        for accepted in [
            format!("{operator}auth:\n  chain: [keys]\n"),
            format!("{operator}auth:\n  chain: [keys]\n  admin_auth: [root]\n"),
            "identity-providers:\n  corp: { module: oidc, max_admin_scope: full }\nauth:\n  chain: [keys]\n  \
             admin_auth: [corp]\n  role_bindings:\n    corp: { admins: { admin_scope: full } }\n"
                .to_owned(),
        ] {
            assert!(judge(&accepted).is_empty(), "{accepted}");
        }
    }

    #[test]
    fn fix1_a_provider_token_is_kept_beside_its_settings() {
        let settings = |entry: &str| {
            let doc = format!(
                "config_version: 1\nidentity-providers:\n  ops: {{ module: admin-tokens, {entry} }}\nauth:\n  \
                 chain: []\n  admin_auth: [ops]\n"
            );
            match settled(&doc).chains().admin.first() {
                Some(Member::Provider { settings, .. }) => settings.as_deref().map(str::to_owned),
                _ => None,
            }
        };
        assert_eq!(
            settings("token: op, settings: { realm: x }").as_deref(),
            Some(r#"{"realm":"x","token":"op"}"#)
        );
        assert_eq!(
            settings("token: op, settings: {}").as_deref(),
            Some(r#"{"token":"op"}"#)
        );
        assert_eq!(
            settings("token: op, settings: { token: own }").as_deref(),
            Some(r#"{"token":"own"}"#)
        );
    }

    #[test]
    fn fix1_a_secure_string_is_dropped_through_the_wiping_type() {
        let source = include_str!("auth.rs");
        let production = source.split("#[cfg(test)]").next().unwrap_or_default();
        let body = production
            .split("impl Drop for SecureString")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .unwrap_or_default();
        assert!(body.contains("Wiped::new("), "{body}");
    }
}

/// A signing secret's reference: `{env: NAME}`, `{file: PATH}` or a secret module's `{module, settings}`; anything else
/// (an inline value) is [`crate::Key::None`], which resolves to nothing.
fn secret_reference(stated: &Value) -> crate::Key {
    crate::load::env_or_file(stated)
        .or_else(|| crate::load::parse_module_key(stated))
        .unwrap_or(crate::Key::None)
}

#[cfg(test)]
mod minting_tests {
    use super::*;

    fn settled(text: &str) -> Settled {
        crate::load::read(text).expect("settles")
    }

    #[test]
    fn the_mints_read_the_policy_the_teams_and_the_granted_kinds() {
        let doc = "config_version: 1\npublic_url: \"https://gw.example\"\nidentity-providers:\n  aws:\n    module: sigv4\n    \
                   issued_kinds: [sigv4]\nauth:\n  key_ttl: 7d\n  policy:\n    self_mint: true\n    max_ttl: 30d\n    \
                   delegated_mint:\n      enabled: true\n      max_ttl: 1h\n      principals: { groups: [team-a] }\n  \
                   role_bindings:\n    okta:\n      engineer: { allowed_pools: [e2e], group: team-a }\n";
        let minting = settled(doc).minting();
        assert_eq!(minting.self_mint, Some(true));
        assert_eq!(minting.max_ttl_secs, Some(30 * 86_400));
        assert_eq!(minting.key_ttl_secs, Some(7 * 86_400));
        assert_eq!(
            minting.teams,
            vec![(
                "okta".to_owned(),
                "engineer".to_owned(),
                "team-a".to_owned()
            )]
        );
        assert_eq!(minting.public_url.as_deref(), Some("https://gw.example"));
        let delegated = minting.delegated.expect("delegated_mint is enabled");
        assert_eq!(delegated.max_ttl_secs, 3_600);
        assert_eq!(
            (
                delegated.max_depth,
                delegated.rate_max,
                delegated.rate_window_secs
            ),
            (1, 10, 60)
        );
        assert_eq!(delegated.groups, vec!["team-a".to_owned()]);
        assert_eq!(
            settled(doc).issued_kinds(),
            vec![("aws".to_owned(), vec!["sigv4".to_owned()])]
        );
        let off = settled("auth:\n  policy:\n    delegated_mint: { enabled: true }\n").minting();
        assert_eq!(off.delegated, None, "no max_ttl: nothing may delegate");
    }

    #[test]
    fn fix1_a_team_is_read_trimmed_and_a_blank_one_is_none() {
        let doc = "config_version: 1\nauth:\n  role_bindings:\n    okta:\n      eng: { group: \" team-a \" }\n      \
                   ops: { group: \"\" }\n";
        assert_eq!(
            settled(doc).minting().teams,
            vec![("okta".to_owned(), "eng".to_owned(), "team-a".to_owned())]
        );
    }
}

#[cfg(test)]
mod ceiling_config_tests {
    #[test]
    fn the_mint_ceilings_and_binding_modes_are_read_per_role() {
        let doc = "config_version: 1\nauth:\n  policy:\n    binding_modes: [user-bound]\n    mint_ceilings:\n      \
                   eng: { max_ttl: 1h, binding_modes: [user-bound], allowed_pools: [e2e] }\n  role_bindings:\n    \
                   okta:\n      eng: { allowed_pools: [e2e], group: team-a }\n      \"*\": { allowed_pools: [open] }\n";
        let minting = crate::load::read(doc).expect("settles").minting();
        assert_eq!(minting.binding_modes, Some(vec!["user-bound".to_owned()]));
        assert_eq!(
            minting.teams,
            vec![("okta".to_owned(), "eng".to_owned(), "team-a".to_owned())]
        );
        let (role, eng) = &minting.ceilings[0];
        assert_eq!(role, "eng");
        assert_eq!(eng.max_ttl_secs, Some(3_600));
        assert_eq!(eng.binding_modes, Some(vec!["user-bound".to_owned()]));
        assert_eq!(
            eng.grants,
            vec![("allowed_pools".to_owned(), vec!["e2e".to_owned()])]
        );
    }
}

#[cfg(test)]
mod passthrough_tests {
    #[test]
    fn the_passthrough_sets_and_the_caller_grants_are_read() {
        let doc = "config_version: 1\nauth:\n  role_bindings:\n    anonymous:\n      \"*\": { allowed_pools: [\"*\"], \
                   allow_caller_credential: [byok] }\npools:\n  upstream_credentials: passthrough\n  byok:\n    members: [m]\n  \
                   lane:\n    upstream_credentials: own\n    members: [m]\n";
        let settled = crate::load::read(doc).expect("settles");
        assert_eq!(settled.passthrough_sets("pools"), vec!["byok".to_owned()]);
        assert_eq!(settled.caller_grants(), vec!["byok".to_owned()]);
        assert!(settled.passthrough_sets("tools").is_empty());
    }
}
