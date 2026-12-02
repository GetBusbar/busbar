// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde::{Deserialize, Serialize};

use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};
use busbar_contract::secret_ref::SecretRef;

/// One entry in the top-level `identity-providers:` NAMED-DEFINITION map (1.5.3). The map
/// KEY is the provider INSTANCE name — the bare name `auth.chain:`, `auth.admin_auth:` and
/// `role_bindings:` all reference — and this value says which `kind: auth` module backs it, how it is
/// configured, and what admin ceiling it carries.
///
/// ```yaml
/// identity-providers:
///   ops-admin:    { module: example-operator, token: { env: OPS_ADMIN_SECRET } }
///   corp-sso:     { module: example-sso, settings: { server: "ldaps://sso.example.com" }, max_admin_scope: read-only }
/// auth:
///   chain:      [keys, corp-sso]     # ← bare NAMES
///   admin_auth: [ops-admin, corp-sso]
///   role_bindings: { corp-sso: { platform: { admin_scope: full } } }
/// ```
///
/// This REVERSES the 1.5.0 inlining: an IdP that serves BOTH planes used to be defined twice (once in
/// `chain:`, once in `admin_auth:`) with two independent copies of its settings that could silently
/// drift. Now it is defined ONCE and referenced twice.
///
/// The built-in `keys` (data-plane signed-key verifier) and the operator credential
/// are referenced BARE with no definition at all; a definition entry exists only when the provider
/// needs config (e.g. the operator credential carrying its `token:` secret ref).
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IdentityProviderCfg {
    /// The module backing this provider: the built-in `keys` / operator credential, or a `kind: auth`
    /// plugin name/alias resolved through the validated plugin registry. REQUIRED, non-empty.
    pub module: String,
    /// Ceiling on the ADMIN scope obtainable through THIS PROVIDER, regardless of what
    /// `role_bindings:` grants. The accepted values are exactly `read-only` and `full` — the two
    /// `admin::v1::contract::Scope::parse` knows. Anything else is a HARD BOOT ERROR
    /// ("unknown max_admin_scope '…': expected read-only or full"): `resolve_auth` copies this
    /// value onto the RESOLVED `AuthChainEntry` for every provider named in `auth.chain:` /
    /// `auth.admin_auth:`, and `config_validate`'s chain-entry rule parses every one of those. It is
    /// never a silently-ignored key.
    ///
    /// THERE IS NO `none`. To grant NO admin authority through a provider, grant no `admin_scope`
    /// under that provider's `role_bindings:` — the ceiling caps what a grant can reach, it cannot
    /// express the absence of one. (An earlier version of this comment listed `none`, and every doc
    /// page and example config copied it from here; they told operators to write a config the binary
    /// refuses. The value list and the "absent = most restrictive" prose below now agree.)
    ///
    /// 1.5.3 moved this ONTO the definition: it used to sit on a data-plane CHAIN entry,
    /// which was incoherent — an admin ceiling is a property of the identity source, not of one
    /// plane's reference to it. Absent = the MOST RESTRICTIVE default (`read-only`) for every
    /// provider EXCEPT the operator credential ([`operator_provider`]), which is `full` by
    /// definition and exempt. `full` from an external IdP is always an explicit opt-in.
    #[serde(default)]
    pub max_admin_scope: Option<String>,
    /// The operator ADMIN credential, for a provider whose `module` is the [`operator_provider`]
    /// (a secret reference). Meaningless on any other module (validated).
    #[serde(default)]
    pub token: Option<SecretRef>,
    /// HOSTED-LOGIN parameters (freeze blocker). The 1.5.2 `auth.methods:` block FOLDED into this
    /// definition: `browser_login` is inherently per-provider, so a separate parallel map was
    /// duplicate structure whose two halves could disagree. PRESENCE of this block is what puts a button on the hosted login page; a provider
    /// without it is headless-only (still usable via `POST /auth/token`).
    #[serde(default)]
    pub browser_login: Option<BrowserLoginCfg>,

    /// The module's own opaque settings (pushed to the auth plugin verbatim).
    #[serde(default)]
    pub settings: busbar_contract::plugin_settings::Settings,
    /// `insecure_transport` beside `module` (TRANSPORT-SECURITY-POLICY §4), as written: parsed and stripped by
    /// [`super::min3::parse_min3`].
    #[serde(default, deserialize_with = "busbar_contract::yaml::untyped_option")]
    pub insecure_transport: Option<busbar_contract::yaml::Value>,
    /// `private_reach` beside `module` (H-OUTBOUND-AUTHZ §3.10): the exact origins this instance may reach at a
    /// private or loopback address, as written; parsed and stripped by [`super::min3::parse_min3`].
    #[serde(default, deserialize_with = "busbar_contract::yaml::untyped_option")]
    pub private_reach: Option<busbar_contract::yaml::Value>,
    /// Core-owned provisioning policy (IF §12.29), never passed as plugin settings.
    #[serde(default, deserialize_with = "provisioning_policy")]
    pub provisioning: Option<busbar_contract::yaml::Value>,
    /// Explicit core-issued credential kinds this instance may read; declarations never grant access.
    #[serde(default, deserialize_with = "issued_kind_grants")]
    pub issued_kinds: Option<Vec<Box<str>>>,
}

fn issued_kind_grants<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Box<str>>>, D::Error> {
    /// One grant: a YAML string and nothing else. The YAML reader hands `null` to a string visitor as
    /// an empty string, so `Box<str>` alone admitted `[null]` (red-proof 9fc5ed4f19).
    struct KindName(Box<str>);
    impl<'de> serde::Deserialize<'de> for KindName {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct Text;
            impl serde::de::Visitor<'_> for Text {
                type Value = KindName;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a credential kind name")
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<KindName, E> {
                    Ok(KindName(v.into()))
                }
                fn visit_unit<E: serde::de::Error>(self) -> Result<KindName, E> {
                    Err(E::invalid_type(serde::de::Unexpected::Unit, &self))
                }
                fn visit_none<E: serde::de::Error>(self) -> Result<KindName, E> {
                    Err(E::invalid_type(serde::de::Unexpected::Option, &self))
                }
            }
            d.deserialize_any(Text)
        }
    }
    Vec::<KindName>::deserialize(deserializer)
        .map(|grants| Some(grants.into_iter().map(|g| g.0).collect()))
}

// Preserve explicit null so policy parsing refuses it instead of silently disabling the mount.
fn provisioning_policy<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<busbar_contract::yaml::Value>, D::Error> {
    busbar_contract::yaml::untyped(deserializer).map(Some)
}

impl IdentityProviderCfg {
    /// Borrow the exact authoring representation under concrete kernel authority.
    pub fn authoring<'a>(
        &'a self,
        seal: &'a busbar_contract::caps::KernelSeal,
    ) -> impl Serialize + 'a {
        #[derive(Serialize)]
        struct View<'a, F0: Serialize, F1: Serialize, F2: Serialize> {
            module: &'a String,
            max_admin_scope: &'a Option<String>,
            token: F0,
            browser_login: F1,
            settings: F2,
            #[serde(skip_serializing_if = "Option::is_none")]
            insecure_transport: Option<&'a busbar_contract::yaml::Value>,
            #[serde(skip_serializing_if = "Option::is_none")]
            private_reach: Option<&'a busbar_contract::yaml::Value>,
            #[serde(skip_serializing_if = "Option::is_none")]
            provisioning: Option<&'a busbar_contract::yaml::Value>,
            #[serde(skip_serializing_if = "Option::is_none")]
            issued_kinds: Option<&'a Vec<Box<str>>>,
        }
        View {
            module: &self.module,
            max_admin_scope: &self.max_admin_scope,
            token: self.token.as_ref().map(|value| value.authoring(seal)),
            browser_login: self.browser_login.as_ref(),
            settings: self.settings.authoring(seal),
            insecure_transport: self.insecure_transport.as_ref(),
            private_reach: self.private_reach.as_ref(),
            provisioning: self.provisioning.as_ref(),
            issued_kinds: self.issued_kinds.as_ref(),
        }
    }
}

pub type IdentityProviders = indexmap::IndexMap<String, IdentityProviderCfg>;

/// A RESOLVED auth-chain entry: one `auth.chain:` / `auth.admin_auth:` NAME joined to the
/// `identity-providers:` definition it references (or synthesized for a bare built-in that needs no
/// definition). This is an INTERNAL type built by busbar-core's `resolve_auth` — it is never
/// deserialized, because 1.5.3 removed the inline chain-entry form entirely (a chain is now a list of
/// bare NAMES).
#[derive(Debug, Clone, PartialEq)]
pub struct AuthChainEntry {
    /// The PROVIDER NAME (the `identity-providers:` key) — the runtime identity `role_bindings.<name>`
    /// binds and `auth_scope_caps` keys off. For a bare built-in this equals the module name.
    pub name: String,
    /// The module backing this provider (built-in `keys` / operator credential, or a plugin
    /// name/alias).
    pub module: String,
    /// The provider's admin ceiling, from its definition. See [`IdentityProviderCfg::max_admin_scope`].
    pub max_admin_scope: Option<String>,
    /// The operator credential's token, from its definition.
    pub token: Option<SecretRef>,

    /// The module's own opaque settings (pushed to an auth plugin verbatim).
    pub settings: busbar_contract::plugin_settings::Settings,
}
impl AuthChainEntry {
    /// Borrow the exact authoring representation under concrete kernel authority.
    pub fn authoring<'a>(
        &'a self,
        seal: &'a busbar_contract::caps::KernelSeal,
    ) -> impl Serialize + 'a {
        #[derive(Serialize)]
        struct View<'a, F0: Serialize, F1: Serialize> {
            name: &'a String,
            module: &'a String,
            max_admin_scope: &'a Option<String>,
            token: F0,
            settings: F1,
        }
        View {
            name: &self.name,
            module: &self.module,
            max_admin_scope: &self.max_admin_scope,
            token: self.token.as_ref().map(|value| value.authoring(seal)),
            settings: self.settings.authoring(seal),
        }
    }
}

impl AuthChainEntry {
    pub fn bare(module: impl Into<String>) -> Self {
        let module = module.into();
        Self {
            name: module.clone(),
            module,
            max_admin_scope: None,
            token: None,
            settings: Default::default(),
        }
    }
}

/// One `auth.role_bindings.<module>.<role>` entry - the operator-owned PURE-AUTH policy granted to
/// a ROLE asserted by that specific module (bindings are NESTED BY MODULE, so `ad.platform`
/// and `<idp>.platform` are distinct grants and a module can never ride another module's binding).
/// An unbound role grants NOTHING (fail closed). Limits live on the bound `group`, never here.
///
/// Unknown keys are refused at parse, as `deny_unknown_fields` refused them: the one family of
/// keys beyond the named fields is a plane grant (`allowed_<root term>`, a list of names, a plane's
/// member sets granted under it like its other kinds), held in [`RoleBindingCfg::plane_grants`];
/// whether a loaded plane declares that root term is validation's to say (`config_validate`).
#[derive(Debug, Deserialize, Serialize, Clone, Default, PartialEq)]
pub struct RoleBindingCfg {
    /// The `groups:` bucket this role's principals charge through. Absent = no group (unlimited).
    #[serde(default)]
    pub group: Option<String>,
    /// The ADMIN scope this role grants: `read-only` | `full`. Absent = no admin access from this
    /// role. A principal holds the UNION of what its bound roles grant (see `Grants` in the contract
    /// module), ceilinged by the asserting module's `max_admin_scope`.
    #[serde(default)]
    pub admin_scope: Option<String>,
    /// The PER-VERB ALLOW-LIST this role grants (#77(9), OWNER-LOCKED,
    /// `docs/design/BUSBAR-1.6.0.md` l.2279: "Each verb is a plain scoped verb authorized by the
    /// per-verb allow-list on the admin credential (`verbs: [ … ]` or `verbs: "*"`; `read-only` and
    /// `full` stay the 1.5.5 shorthands)"). Either [`ALL_ADMIN_VERBS`] — every verb, exactly what
    /// `admin_scope: full` grants — or a list of the closed admin table's operation names
    /// (`[get_keys, post_keys]`), each admitted whatever rung it needs. `admin_scope:` keeps its
    /// 1.5.5 meaning beside it; a principal holds the UNION of both across its bound roles. ABSENT =
    /// only what `admin_scope` grants, byte for byte the 1.5.5 grant.
    ///
    /// Held as the value the operator wrote and read through [`RoleBindingCfg::verb_grant`];
    /// `config_validate` refuses any other shape and any name the closed table does not declare
    /// (fail closed: a typo'd verb must never sit inert while the operator believes it granted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verbs: Option<busbar_contract::json::Value>,
    /// CALLER-KEY rule 3: the Caller-source member sets (`upstream_credentials: passthrough`) this role may use,
    /// bringing its own upstream key on the carrier assembly fixed (`["*"]` = every such set). A grant of its own
    /// kind ([`crate::auth_bindings::caller_source::CALLER_CREDENTIAL_KIND`]), judged by the ordinary reach check
    /// before any credential is read: no `allowed_<root term>` list reaches a Caller-source set by itself. Empty =
    /// none. A name that is no such set is refused at assembly (BUSBAR-3416).
    ///
    /// The operator's key is `allow_caller_credential`; the field holds member-set NAMES, never credential
    /// material, so it is named for what it holds.
    #[serde(
        rename = "allow_caller_credential",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub caller_credential_sets: Vec<String>,
    /// DATA-PLANE grants (W9), every plane alike, each under its plane's grant name
    /// `allowed_<root term>` (the root term as the plane declares it, never pluralised by core; it
    /// grants every kind that plane declares, its member sets among them), three-state per field:
    /// absent (or `null`) = no list stated, `[]` = none, a list = exactly those. Read as ONE grant
    /// ([`RoleBindingCfg::scope_grant`]); a binding stating no field states no grant list at all.
    #[serde(flatten, deserialize_with = "plane_grant_fields")]
    pub plane_grants: std::collections::BTreeMap<String, Vec<String>>,
}

fn plane_grant_fields<'de, D>(
    de: D,
) -> Result<std::collections::BTreeMap<String, Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    plane_grants_beside(
        de,
        "`group`, `admin_scope`, `verbs`, `allow_caller_credential`",
        None,
    )
}

/// A mint ceiling's plane grants: the keys beyond its named fields (see [`plane_grants_beside`]).
fn ceiling_grant_fields<'de, D>(
    de: D,
) -> Result<std::collections::BTreeMap<String, Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    plane_grants_beside(
        de,
        "`max_ttl`, `binding_modes`, `allow_caller_credential`",
        Some(ALLOW_CALLER_CREDENTIAL),
    )
}

/// The plane grants (`allowed_<root term>`, each a list of names) among the keys a struct leaves
/// beyond its named fields `own`. Any other key is refused, naming `own`, as `deny_unknown_fields`
/// refused it: a typo'd key must fail the parse, never sit inert. A grant field written `null`
/// states no list, exactly as the field left out does (the three-state a typed optional field read).
/// `also`: one more grant key, held in the same map (a mint ceiling's `allow_caller_credential`).
fn plane_grants_beside<'de, D>(
    de: D,
    own: &str,
    also: Option<&str>,
) -> Result<std::collections::BTreeMap<String, Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error as _;
    let raw = std::collections::BTreeMap::<String, busbar_contract::json::Value>::deserialize(de)?;
    let mut grants = std::collections::BTreeMap::new();
    for (field, value) in raw {
        if !crate::governance::is_plane_grant_field(&field) && also != Some(field.as_str()) {
            return Err(D::Error::custom(format!(
                "unknown field `{field}`, expected one of {own}, or a plane grant \
                 `allowed_<root term>`"
            )));
        }
        if value.is_null() {
            continue;
        }
        let names = value
            .as_array()
            .and_then(|items| {
                items
                    .iter()
                    .map(|item| item.as_str().map(str::to_string))
                    .collect::<Option<Vec<_>>>()
            })
            .ok_or_else(|| D::Error::custom(format!("`{field}` must be a list of names")))?;
        grants.insert(field, names);
    }
    Ok(grants)
}

pub const ALL_ADMIN_VERBS: &str = "*";

/// CALLER-KEY rule 3: the role-binding key that grants the Caller-source member sets it names (`["*"]` = every one).
pub const ALLOW_CALLER_CREDENTIAL: &str = "allow_caller_credential";

pub const UNGOVERNED_ROLE: &str = "*";

/// One role binding's `verbs:` grant, read off the value the operator wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerbGrant {
    /// `verbs: "*"` — every verb, the same grant as `admin_scope: full`.
    All,
    /// `verbs: [ … ]` — exactly these closed-table operation names.
    Named(Vec<String>),
}

/// One kind's grant out of a binding's fields (its plane's `allowed_<root term>`), three-state: `None` = the field is absent
/// (every value of the kind), `Some([])` = none, `Some(list)` = exactly those. The kind is a
/// plane-declared resource kind; core reads every kind the same way.
fn kind_grant<'a>(
    kind: &str,
    plane_grants: &'a std::collections::BTreeMap<String, Vec<String>>,
) -> Option<&'a [String]> {
    let field = crate::plane_grants::grant::grant_field(kind)?;
    plane_grants.get(&field).map(Vec::as_slice)
}

impl RoleBindingCfg {
    /// This binding's grant of one plane-declared resource kind (its plane's `allowed_<root term>`), read the same
    /// way for every kind. See [`kind_grant`].
    pub fn kind_grant(&self, kind: &str) -> Option<&[String]> {
        kind_grant(kind, &self.plane_grants)
    }

    /// This binding's grant list, every kind alike: `None` when it states no grant field at all,
    /// else exactly the scopes its fields name (`Some([])` = none). A field naming no loaded plane's
    /// grant names no scope here; validation refuses it (`config_validate`).
    pub fn scope_grant(&self) -> Option<Vec<busbar_contract::records::ScopeRef>> {
        (!self.plane_grants.is_empty() || !self.caller_credential_sets.is_empty()).then(|| {
            self.plane_grants
                .iter()
                .filter_map(|(field, names)| {
                    crate::governance::plane_grant_kinds(field).map(|kinds| (kinds, names))
                })
                .flat_map(|(kinds, names)| {
                    kinds.into_iter().flat_map(move |kind| {
                        names
                            .iter()
                            .map(move |value| busbar_contract::records::ScopeRef {
                                kind: kind.clone(),
                                value: value.clone(),
                            })
                    })
                })
                .chain(self.caller_credential_sets.iter().map(|value| {
                    busbar_contract::records::ScopeRef {
                        kind: crate::auth_bindings::caller_source::CALLER_CREDENTIAL_KIND.into(),
                        value: value.clone(),
                    }
                }))
                .collect()
        })
    }

    pub fn verb_grant(&self) -> Option<Result<VerbGrant, String>> {
        let value = self.verbs.as_ref()?;
        Some(if value.as_str() == Some(ALL_ADMIN_VERBS) {
            Ok(VerbGrant::All)
        } else if let Some(items) = value.as_array() {
            items
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| format!("a list holding {item}"))
                })
                .collect::<Result<Vec<_>, _>>()
                .map(VerbGrant::Named)
        } else {
            Err(value.to_string())
        })
    }
}

pub type RoleBindings =
    std::collections::BTreeMap<String, std::collections::BTreeMap<String, RoleBindingCfg>>;

/// A TOKEN BINDING MODE (`auth.policy.binding_modes:` / a mint ceiling's `binding_modes:`), 1.6.0.
/// The lifecycle a minted token is bound to, admin-policied:
/// - `time-bound` — expires at its `exp`, no identity tie (the app/service-token lifecycle).
/// - `user-bound` — records the minting IdP subject for ATTRIBUTION and is short-lived; the client
///   re-exchanges against the IdP to stay live (the honest, buildable form — NOT a per-use IdP
///   introspection floor, which standard IdP flows cannot provide).
/// - `both` — strongest: time-bound AND carries the IdP subject.
///
/// 1.6.0 auth grammar: the mode is PARSED, VALIDATED, CARRIED and CONSULTED — a mint whose requested
/// mode falls outside the policy's allowed set is refused at `MintPolicy::check_mint` (`admin/mod.rs`).
/// An omitted `auth.policy.binding_modes` allows every mode, so a deployment that configures none
/// keeps byte-identical existing behavior. `rename_all = "kebab-case"` fixes the wire spelling
/// (`time-bound` / `user-bound` / `both`); an enum (not a bare string) means an unknown mode fails
/// boot rather than sitting inert, and adding a mode later is an additive enum-variant append.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BindingMode {
    /// Expires at `exp`; no identity tie. The app/service-token lifecycle.
    TimeBound,
    /// Records the IdP subject for attribution; short-lived + client re-exchange.
    UserBound,
    /// Time-bound AND carries the IdP subject (strongest).
    Both,
}

impl BindingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            BindingMode::TimeBound => "time-bound",
            BindingMode::UserBound => "user-bound",
            BindingMode::Both => "both",
        }
    }
}

/// One per-role MINT CEILING (`auth.policy.mint_ceilings.<role>:`), 1.6.0. The upper bound on what a
/// DELEGATED minter holding that role may ever mint — the config-side DEFINITION of the ceiling whose
/// CORE-SIDE enforcement (`MintPolicy::check_mint`, `admin/mod.rs`) mitigates the compromised-app-admin
/// threat (review H2/H3). All fields optional; an omitted ceiling for a role imposes no additional cap here.
/// Unknown keys are refused at parse, as `deny_unknown_fields` refused them (a typo'd cap key must
/// fail boot, never silently widen the ceiling): the one family of keys beyond the named fields is a
/// plane grant (`allowed_<root term>`), held in [`MintCeilingCfg::plane_grants`].
///
/// The grant cap is one grammar for every kind (`governance::mint_policy::RoleCeiling`): a ceiling
/// stating no grant field caps no grant; a ceiling stating any grant field (a plane's
/// `allowed_<root term>`, its member sets among the kinds it grants) allows only the kinds those
/// fields grant and, under each, only the listed names (`[]` = none, `["*"]` = every name of the kind).
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Serialize)]
#[serde(default)]
pub struct MintCeilingCfg {
    /// The longest TTL this role may mint, a duration string (`"7d"`, `"24h"`, …) parsed by
    /// `parse_duration_secs`. Absent ⇒ no ceiling-specific cap (the block-level `max_ttl` still applies).
    pub max_ttl: Option<String>,
    /// The binding modes this role may mint. Absent ⇒ the block-level `binding_modes` applies. Present,
    /// it narrows the block-level list: every entry must be one the block-level list allows (refused
    /// at validation), and a mint must satisfy both.
    pub binding_modes: Option<Vec<BindingMode>>,
    /// The plane grants this role may mint against, each under its plane's grant name
    /// `allowed_<root term>` exactly as a role binding writes it ([`RoleBindingCfg::plane_grants`]).
    /// Whether a loaded plane declares that root term is validation's to say (`config_validate`).
    /// Beside them, `allow_caller_credential` (the role binding's own word, held in this map): the
    /// Caller-source member sets this role may mint the caller-credential grant of. A ceiling that
    /// does not state it allows none of that grant (BYOK K3). Empty on every 1.5.5 ceiling, and then
    /// serialized as nothing.
    #[serde(flatten, deserialize_with = "ceiling_grant_fields")]
    pub plane_grants: std::collections::BTreeMap<String, Vec<String>>,
}

/// The `auth.policy:` block (1.6.0, ADDITIVE) — operator-authored token-mint POLICY, the config half
/// of the config-vs-store split (policy DECLARES how minting is bounded; the minted tokens themselves
/// are DATA → store). Every field optional: an omitted `auth.policy:` block is `Default` and changes
/// nothing (byte-identical existing behavior). A configured block IS enforced: `self_mint` gates the
/// self-serve path (`auth/self_keys.rs`) and the binding-mode / TTL / member set ceilings are applied at
/// `MintPolicy::check_mint` (`admin/mod.rs`).
/// `deny_unknown_fields`: a typo'd policy key must fail boot, not silently disable a control.
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthPolicyCfg {
    /// May users SELF-SERVE mint (`POST /auth/token`)? `None` ⇒ today's behavior (self-mint available
    /// whenever an IdP is configured), unchanged. `Some(false)` DISABLES the self-serve path — an
    /// authenticated, otherwise-eligible identity is refused 403 (`auth/self_keys.rs`); `Some(true)`
    /// makes the intent explicit. Consulted by the mint path after identity is established.
    pub self_mint: Option<bool>,
    /// The binding modes the deployment permits at mint. `None` ⇒ all modes allowed. An explicit list
    /// narrows what a minter may request; a mint of a mode outside it IS refused at
    /// `MintPolicy::check_mint` (`admin/mod.rs`).
    pub binding_modes: Option<Vec<BindingMode>>,
    /// The MAX TTL any minted token may carry, a duration string. Absent ⇒ no policy ceiling (the
    /// admin API's own default applies).
    pub max_ttl: Option<String>,
    /// Per-role mint ceilings (`mint_ceilings.<role>:`) — the delegated-app-admin caps (review H2/H3).
    /// Empty by default.
    #[serde(default)]
    pub mint_ceilings: std::collections::BTreeMap<String, MintCeilingCfg>,
    /// The `auth.policy.delegated_mint:` block (A2): who may delegate a strict subset of its own
    /// authority to a short-lived key, and the bounds. Absent ⇒ `enabled: false`, nothing delegates.
    #[serde(default, skip_serializing_if = "DelegatedMintCfg::is_default")]
    pub delegated_mint: DelegatedMintCfg,
}

/// The most verify-only delegate-signing keys `auth.signing_keys_verify_only` may list: the previous
/// key during a rotation, and one more for a rotation begun before the last finished.
pub const VERIFY_ONLY_KEYS_MAX: usize = 2;

/// The deepest delegation chain any config may allow (`NEST_DEPTH_MAX`'s bound for nested delegation chains).
pub const DELEGATED_DEPTH_CAP: u32 = 3;

/// The longest `delegated_mint.max_ttl` any config may state: 24 hours, in seconds.
pub const DELEGATED_TTL_CAP_SECS: u64 = 24 * 60 * 60;

/// `auth.policy.delegated_mint:` (A2 design section 6). A principal delegates a strict subset of its
/// own authority to a new short-lived, revocable key. `enabled` gates the endpoint and the host ops;
/// a reload that turns it off stops new mints at once and leaves existing delegated keys valid until
/// they expire or are revoked. `deny_unknown_fields`: a typo'd key fails boot.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct DelegatedMintCfg {
    /// Gates the endpoint and the ops. Default `false`.
    pub enabled: bool,
    /// Who may delegate. Empty ⇒ nobody (refused at boot when `enabled`).
    pub principals: DelegatedPrincipalsCfg,
    /// The longest TTL a delegate may carry, a duration string. Required when `enabled`; also
    /// clamped by `auth.policy.max_ttl`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_ttl: Option<String>,
    /// The longest delegation chain: 1 = a delegate cannot delegate; at most [`DELEGATED_DEPTH_CAP`].
    pub max_depth: u32,
    /// A delegate must carry a spend ceiling.
    pub require_ceiling: bool,
    /// The upper bound on a delegate's spend ceiling, in micros of the bucket currency.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_ceiling_micros: Option<u64>,
    /// Mints per principal per window, the existing `max` + `window` grammar (`window` is a duration).
    pub rate: DelegatedRateCfg,
    /// Host-op callers by loaded plane instance name. Absent ⇒ no plane may mint. The per-instance
    /// block has no keys yet; it is a struct so later keys are additive.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub instances: std::collections::BTreeMap<String, DelegatedInstanceCfg>,
}

impl Default for DelegatedMintCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            principals: DelegatedPrincipalsCfg::default(),
            max_ttl: None,
            max_depth: 1,
            require_ceiling: false,
            max_ceiling_micros: None,
            rate: DelegatedRateCfg::default(),
            instances: std::collections::BTreeMap::new(),
        }
    }
}

impl DelegatedMintCfg {
    /// Whether the block is exactly the default (so a config without it serializes unchanged).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Who may delegate: a principal matches when it is listed by id, belongs to a listed group, or
/// carries every listed label. All empty ⇒ nobody.
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct DelegatedPrincipalsCfg {
    pub groups: Vec<String>,
    pub labels: std::collections::BTreeMap<String, String>,
    pub ids: Vec<String>,
}

impl DelegatedPrincipalsCfg {
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty() && self.labels.is_empty() && self.ids.is_empty()
    }
}

/// `max` mints per `window` (a duration string), per principal.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct DelegatedRateCfg {
    pub max: u32,
    pub window: String,
}

impl Default for DelegatedRateCfg {
    fn default() -> Self {
        Self {
            max: 10,
            window: "1m".to_string(),
        }
    }
}

/// One host-op caller's block. No keys yet: a key written here is refused at parse.
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct DelegatedInstanceCfg {}

/// Per-provider browser-login parameters (`identity-providers.<name>.browser_login:`). PRESENCE of
/// this block is what makes a provider show a button on the hosted login page; a provider WITHOUT it
/// is headless-only (still usable via `POST /auth/token`). `deny_unknown_fields`: a typo here must
/// fail boot, not silently disable the button.
///
/// The login client's own credentials (`client_id`, `client_secret`) are NOT core keys (KR-I9,
/// KA-F49): they are the auth instance's settings (`identity-providers.<name>.settings`), which the
/// plugin declares and core resolves like any other settings secret. A `client_id`/`client_secret`
/// written here is refused as an unknown field naming the key; the upgrade from 1.5.5 moves both into
/// the definition's `settings`.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BrowserLoginCfg {
    /// This provider's per-account failure ceiling for credential sign-in (1..=100), overriding
    /// `auth.login_limits.per_account.max_failures`. Set it below the directory's lockout
    /// threshold: `max_failures × ceil(directory reset window / failure_window) < threshold`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_failures: Option<u32>,
    /// This provider's failure window (`15m`, `1h`; 1m..=24h), overriding
    /// `auth.login_limits.per_account.window`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_window: Option<String>,
}

/// One RESOLVED hosted-login method — the projection of an `identity-providers:` definition that
/// carries a `browser_login:` block (freeze blocker). Built by busbar-core's `resolve_auth`, never
/// deserialized: the config-facing shape is the provider definition itself, and this is just the
/// slice of it the login machinery reads.
#[derive(Debug, Clone, PartialEq)]
pub struct AuthMethodCfg {
    /// The `kind: auth` PLUGIN backing this method — the provider definition's `module:`. Distinct
    /// from the map KEY, which is the provider NAME (two named providers may share one module).
    pub module: String,
    /// Browser-login parameters; `Some` ⇒ this provider renders a button on the hosted login page.
    pub browser_login: Option<BrowserLoginCfg>,

    /// The module's own opaque settings, pushed to the module verbatim (issuer, audience, …).
    pub settings: busbar_contract::plugin_settings::Settings,
}
impl AuthMethodCfg {
    /// Borrow the exact authoring representation under concrete kernel authority.
    pub fn authoring<'a>(
        &'a self,
        seal: &'a busbar_contract::caps::KernelSeal,
    ) -> impl Serialize + 'a {
        #[derive(Serialize)]
        struct View<'a, F0: Serialize, F1: Serialize> {
            module: &'a String,
            browser_login: F0,
            settings: F1,
        }
        View {
            module: &self.module,
            browser_login: self.browser_login.as_ref(),
            settings: self.settings.authoring(seal),
        }
    }
}

pub type AuthMethods = indexmap::IndexMap<String, AuthMethodCfg>;

/// The WIRE shape of the `auth:` block (1.5.3). `chain:` / `admin_auth:` are lists of bare NAMES
/// referencing the top-level `identity-providers:` map (or a bare built-in) — the inline
/// `- <module>: { settings: … }` entry form is REMOVED: a provider is defined once, by name.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields, default)]
pub struct AuthDeployCfg {
    /// Unknown-key refresh interval; the host enforces the adopted five-second minimum.
    pub unknown_key_refresh_s: u64,
    /// ADMIN-API-1.6 6.2: when true, a guarded config mutation without `If-Match` is refused
    /// with 428 (`precondition_required` / `if_match_required`, RFC 6585). Absent or false accepts its absence.
    pub require_if_match: Option<bool>,
    /// See [`AuthCfg::signing_key`].
    #[serde(default)]
    pub signing_key: Option<SecretRef>,
    /// See [`AuthCfg::signing_keys_verify_only`].
    #[serde(default)]
    pub signing_keys_verify_only: Vec<SecretRef>,
    /// The DATA-PLANE authentication chain, as ordered PROVIDER NAMES. Empty (the default) is the
    /// open front door. `keys` is the built-in signed-key verifier, referenced bare.
    #[serde(default)]
    pub chain: Vec<String>,
    /// The ADMIN auth chain gating `/api/v1/admin/*`, as ordered PROVIDER NAMES. Default
    /// [`default_admin_auth_names`]. `[]` is refused (1.6.0 has no open admin posture).
    #[serde(default = "default_admin_auth_names")]
    pub admin_auth: Vec<String>,
    /// Role → policy bindings, NESTED BY PROVIDER NAME (see [`RoleBindingCfg`]).
    #[serde(default)]
    pub role_bindings: RoleBindings,
    /// See [`AuthCfg::key_ttl`].
    #[serde(default)]
    pub key_ttl: Option<String>,
    /// The `auth.policy:` token-mint POLICY block (1.6.0, additive). See [`AuthPolicyCfg`]. Absent ⇒
    /// `Default` (no policy caps), unchanged behavior.
    #[serde(default)]
    pub policy: AuthPolicyCfg,
    /// The `auth.login_limits:` block: the credential sign-in attempt limiter (see
    /// [`LoginLimitsCfg`]). Absent ⇒ the owner-signed defaults; the limiter is always on.
    #[serde(default)]
    pub login_limits: LoginLimitsCfg,
    /// Core-owned native verifier cache policy (IF §12.28), never plugin settings.
    #[serde(default)]
    pub verdict_cache: VerdictCacheCfg,
    /// Core-owned outbound credential custody policy (IF §12.18).
    #[serde(default)]
    pub outbound: OutboundCredentialCfg,
    /// The bounds on unused one-time tokens (see [`OneTimeTokensCfg`]). Absent: the defaults.
    #[serde(default)]
    pub one_time_tokens: OneTimeTokensCfg,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct OutboundCredentialCfg {
    pub refresh_ahead_s: u32,
    pub min_mint_interval_s: u32,
    pub mint_deadline_s: u32,
    pub max_keys_per_instance: u32,
    pub max_hold_s: u32,
}

impl Default for OutboundCredentialCfg {
    fn default() -> Self {
        let policy = crate::custody::CredPolicy::DEFAULT;
        Self {
            refresh_ahead_s: policy.refresh_ahead_s,
            min_mint_interval_s: policy.min_mint_interval_s,
            mint_deadline_s: policy.mint_deadline_s,
            max_keys_per_instance: policy.max_keys_per_instance,
            max_hold_s: policy.max_hold_s,
        }
    }
}

impl OutboundCredentialCfg {
    pub fn resolve(self) -> Result<crate::custody::CredPolicy, &'static str> {
        crate::custody::CredPolicy {
            refresh_ahead_s: self.refresh_ahead_s,
            min_mint_interval_s: self.min_mint_interval_s,
            mint_deadline_s: self.mint_deadline_s,
            max_keys_per_instance: self.max_keys_per_instance,
            max_hold_s: self.max_hold_s,
        }
        .checked()
    }
}

/// `auth.one_time_tokens`: the bounds on unused one-time tokens core's native issuer holds. The bound
/// always applies; the defaults (256 per key, 4,096 per node) are the 1.6 ticket custody's
/// (ed9b07727e). Checked at load: each at least 1, the per-key bound within the per-node one.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct OneTimeTokensCfg {
    /// The most unused one-time tokens one issuer key holds on one node.
    pub max_unused_per_key: u32,
    /// The most unused one-time tokens one node holds across every key.
    pub max_unused_per_node: u32,
}

impl Default for OneTimeTokensCfg {
    fn default() -> Self {
        let caps = crate::auth::native_ticket::TicketCaps::DEFAULT;
        Self {
            max_unused_per_key: u32::try_from(caps.per_key).unwrap_or(u32::MAX),
            max_unused_per_node: u32::try_from(caps.per_node).unwrap_or(u32::MAX),
        }
    }
}

impl OneTimeTokensCfg {
    pub fn resolve(self) -> Result<crate::auth::native_ticket::TicketCaps, &'static str> {
        crate::auth::native_ticket::TicketCaps {
            per_key: usize::try_from(self.max_unused_per_key).unwrap_or(usize::MAX),
            per_node: usize::try_from(self.max_unused_per_node).unwrap_or(usize::MAX),
        }
        .checked()
    }
}

/// `auth.verdict_cache` uses the kernel cache's adopted defaults and bounds.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct VerdictCacheCfg {
    pub default_ttl_s: u32,
    pub max_ttl_s: u32,
    pub max_entries: u32,
    pub max_identity_bytes: u32,
}

impl Default for VerdictCacheCfg {
    fn default() -> Self {
        let policy = crate::auth::verdicts::VerdictPolicy::DEFAULT;
        Self {
            default_ttl_s: policy.default_ttl_s,
            max_ttl_s: policy.max_ttl_s,
            max_entries: policy.max_entries,
            max_identity_bytes: policy.max_identity_bytes,
        }
    }
}

impl VerdictCacheCfg {
    pub fn resolve(self) -> Result<crate::auth::verdicts::VerdictPolicy, &'static str> {
        crate::auth::verdicts::VerdictPolicy {
            default_ttl_s: self.default_ttl_s,
            max_ttl_s: self.max_ttl_s,
            max_entries: self.max_entries,
            max_identity_bytes: self.max_identity_bytes,
        }
        .checked()
    }
}

/// `auth.login_limits:` as written. Every key is optional; absent keys take the defaults in
/// `crate::auth::login_limits::policy`.
#[derive(Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct LoginLimitsCfg {
    /// Failures per account (keyed across every credential method). Cannot be disabled.
    pub per_account: LoginLimitCfg,
    /// Failures and submissions per client source.
    pub per_source: SourceLimitCfg,
    /// The global alarm.
    pub global: GlobalLimitCfg,
    /// The admin door: presented-and-refused admin credentials per source.
    pub admin: LoginLimitCfg,
}

/// A failure ceiling as written: `max_failures` per `window` (a duration string).
#[derive(Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct LoginLimitCfg {
    /// The ceiling.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_failures: Option<u32>,
    /// The window (`15m`, `1h`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
}

/// `auth.login_limits.per_source:` as written.
#[derive(Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct SourceLimitCfg {
    /// `false` disables per-source limits (logged at every boot).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Failures per address (IPv4) or /64 (IPv6) per window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_failures: Option<u32>,
    /// The window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
    /// Submissions per minute per source, whatever their outcome.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_submissions_per_minute: Option<u32>,
}

/// `auth.login_limits.global:` as written.
#[derive(Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct GlobalLimitCfg {
    /// `false` disables the global alarm (logged at every boot).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Failures per minute on one node that trip the alarm.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_failures_per_minute: Option<u32>,
}

impl Default for AuthDeployCfg {
    fn default() -> Self {
        Self {
            unknown_key_refresh_s: 30,
            require_if_match: None,
            signing_key: None,
            signing_keys_verify_only: Vec::new(),
            chain: Vec::new(),
            admin_auth: default_admin_auth_names(),
            role_bindings: RoleBindings::new(),
            key_ttl: None,
            policy: AuthPolicyCfg::default(),
            login_limits: LoginLimitsCfg::default(),
            verdict_cache: VerdictCacheCfg::default(),
            outbound: OutboundCredentialCfg::default(),
            one_time_tokens: OneTimeTokensCfg::default(),
        }
    }
}

/// The RESOLVED `auth:` block — each `chain:`/`admin_auth:` NAME joined to its `identity-providers:`
/// definition (see busbar-core's `resolve_auth`). This is what every runtime consumer reads; it is
/// constructed by `resolve`, never parsed from YAML.
#[derive(Debug, Clone)]
pub struct AuthCfg {
    pub outbound: OutboundCredentialCfg,
    pub unknown_key_refresh_s: u64,
    /// The authored native verifier cache policy, retained for config round trips.
    pub verdict_cache: VerdictCacheCfg,
    /// `auth.one_time_tokens` as written, retained for config round trips (checked into `Min3Config`).
    pub one_time_tokens: OneTimeTokensCfg,
    /// Whether guarded admin mutations require `If-Match`; copied from the direct `auth` key.
    pub require_if_match: Option<bool>,
    /// The key-signing key: a SECRET REFERENCE resolving to the ed25519 signing key busbar
    /// mints + verifies virtual-key tokens with. Fleet-shared (every node verifying the same tokens
    /// resolves the same key). REQUIRED when the data-plane chain names the built-in `keys` verifier
    /// (signed-token auth); `config_validate` fails closed if it is missing there. 1.5.1 BREAKING:
    /// busbar NO LONGER auto-generates one when absent (the 1.5.0 generate-and-persist-beside-config
    /// behavior boot-looped a read-only config mount) - generate one with
    /// `busbar --generate-signing-key`. Rotating it revokes every outstanding key.
    pub signing_key: Option<SecretRef>,
    /// Older delegate-signing keys the delegate verifier still accepts, at most [`VERIFY_ONLY_KEYS_MAX`],
    /// each a secret reference parsed like `signing_key`. The delegate keyset is `signing_key` plus
    /// these; minting uses `signing_key` only. Refused when one equals `signing_key` or when
    /// `signing_key` is absent. Rotation: add the new key here on every node, swap it into
    /// `signing_key` (old key here), remove the old key after `delegated_mint.max_ttl`.
    pub signing_keys_verify_only: Vec<SecretRef>,
    /// The DATA-PLANE authentication CHAIN — resolved provider entries in config order. Empty is the
    /// open front door.
    pub chain: Vec<AuthChainEntry>,
    /// The ADMIN auth chain gating `/api/v1/admin/*` (the parallel of `chain` for the operator
    /// surface). Default [`default_admin_auth`]. `[]` is refused (1.6.0 has no open admin posture).
    pub admin_auth: Vec<AuthChainEntry>,
    /// Role -> policy bindings, NESTED BY PROVIDER NAME (see [`RoleBindingCfg`]).
    pub role_bindings: RoleBindings,
    /// The resolved hosted-login methods — every `identity-providers:` entry, keyed by provider name
    /// (see [`AuthMethods`], freeze blocker). Empty when no providers are defined.
    pub methods: AuthMethods,
    /// Admin-set default lifetime for self-service / minted keys (`auth.key_ttl:`), a duration string
    /// (`"90d"`, `"24h"`, …) parsed by `parse_duration_secs`. Absent ⇒ the built-in
    /// `DEFAULT_KEY_TTL_SECS` (90d).
    pub key_ttl: Option<String>,
    /// The resolved `auth.policy:` token-mint POLICY block (1.6.0, additive). Carried verbatim from
    /// [`AuthDeployCfg::policy`]; `Default` when the block is omitted. Enforced at mint:
    /// `self_mint` gates the self-serve exchange and the TTL / member set / binding-mode ceilings are
    /// applied at `MintPolicy::check_mint` (see [`AuthPolicyCfg`]).
    pub policy: AuthPolicyCfg,
}
impl AuthCfg {
    /// Borrow the exact authoring representation under concrete kernel authority.
    pub fn authoring<'a>(
        &'a self,
        seal: &'a busbar_contract::caps::KernelSeal,
    ) -> impl Serialize + 'a {
        #[derive(Serialize)]
        struct View<'a, F0: Serialize, F1: Serialize, F2: Serialize, F3: Serialize, F4: Serialize> {
            outbound: &'a OutboundCredentialCfg,
            unknown_key_refresh_s: u64,
            verdict_cache: &'a VerdictCacheCfg,
            one_time_tokens: &'a OneTimeTokensCfg,
            require_if_match: &'a Option<bool>,
            signing_key: F0,
            signing_keys_verify_only: F4,
            chain: F1,
            admin_auth: F2,
            role_bindings: &'a RoleBindings,
            methods: F3,
            key_ttl: &'a Option<String>,
            policy: &'a AuthPolicyCfg,
        }
        View {
            outbound: &self.outbound,
            unknown_key_refresh_s: self.unknown_key_refresh_s,
            verdict_cache: &self.verdict_cache,
            one_time_tokens: &self.one_time_tokens,
            require_if_match: &self.require_if_match,
            signing_key: self.signing_key.as_ref().map(|value| value.authoring(seal)),
            signing_keys_verify_only: self
                .signing_keys_verify_only
                .iter()
                .map(|value| value.authoring(seal))
                .collect::<Vec<_>>(),
            chain: self
                .chain
                .iter()
                .map(|value| value.authoring(seal))
                .collect::<Vec<_>>(),
            admin_auth: self
                .admin_auth
                .iter()
                .map(|value| value.authoring(seal))
                .collect::<Vec<_>>(),
            role_bindings: &self.role_bindings,
            methods: self
                .methods
                .iter()
                .map(|(name, value)| (name, value.authoring(seal)))
                .collect::<indexmap::IndexMap<_, _>>(),
            key_ttl: &self.key_ttl,
            policy: &self.policy,
        }
    }
}

impl AuthCfg {
    pub fn default_none() -> Self {
        Self {
            outbound: OutboundCredentialCfg::default(),
            unknown_key_refresh_s: 30,
            verdict_cache: VerdictCacheCfg::default(),
            one_time_tokens: OneTimeTokensCfg::default(),
            require_if_match: None,
            signing_key: None,
            signing_keys_verify_only: Vec::new(),
            chain: vec![],
            admin_auth: default_admin_auth(),
            role_bindings: RoleBindings::new(),
            methods: AuthMethods::new(),
            key_ttl: None,
            policy: AuthPolicyCfg::default(),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_chain(chain: Vec<AuthChainEntry>) -> Self {
        Self {
            chain,
            ..Self::default_none()
        }
    }

    /// The 1.5 `token:` on the operator-backed entry, if any: refused by validation (OPERATOR-FROM-
    /// ADMITTED-AUTH §3.5) and kept only as the 1.5 migration source. Nothing at runtime reads it.
    pub fn operator_token_ref(&self) -> Option<&SecretRef> {
        self.operator_token().map(|(_, reference)| reference)
    }

    /// [`Self::operator_token_ref`] with the provider name of the entry that holds it (its
    /// `identity-providers:` key), so a refusal over the reference names the instance, never its source.
    pub fn operator_token(&self) -> Option<(&str, &SecretRef)> {
        self.admin_auth
            .iter()
            .chain(self.chain.iter())
            .find(|e| names_operator(&e.module))
            .and_then(|e| e.token.as_ref().map(|token| (e.name.as_str(), token)))
    }

    /// The request fields core's built-in `keys` reader takes a core-issued key from: the data
    /// chain's `keys` entry's `settings.carriers` (a list of lowercase field names, operator config),
    /// or [`crate::issued::KeyCarriers::default`] when the chain has no `keys` entry or it names
    /// none. A malformed list is refused, never narrowed or widened.
    pub fn key_carriers(&self) -> Result<crate::issued::KeyCarriers, String> {
        let Some(entry) = self.chain.iter().find(|e| e.module == KEYS_MODULE) else {
            return Ok(crate::issued::KeyCarriers::default());
        };
        let at = format!("identity-providers.{}.settings.carriers", entry.name);
        let seal = crate::seal::acquire();
        let doc = busbar_contract::json::to_value(&entry.settings.authoring(&seal))
            .map_err(|error| format!("{at}: {error}"))?;
        let Some(listed) = doc.get("carriers") else {
            return Ok(crate::issued::KeyCarriers::default());
        };
        let names = listed
            .as_array()
            .and_then(|items| {
                items
                    .iter()
                    .map(|item| item.as_str())
                    .collect::<Option<Vec<_>>>()
            })
            .ok_or_else(|| format!("{at} must be a list of field names"))?;
        // The proof-of-possession field is no credential carrier (BUSBAR-3181): refused here,
        // where every apply reads the carriers, never as a refusal of each request carrying it.
        if let Some(field) = crate::issuer::seam::proof_field() {
            if let Some(named) = names.iter().find(|name| name.eq_ignore_ascii_case(field)) {
                return Err(
                    crate::diagnostics::coded::config_auth_carrier_proof_field(&at, named)
                        .to_string(),
                );
            }
        }
        crate::issued::KeyCarriers::configured(&names).map_err(|error| format!("{at}: {error}"))
    }

    pub fn usable_mint_path(&self) -> bool {
        self.admin_auth.iter().any(|e| {
            let operator = names_operator(&e.module);
            (operator && !e.settings.is_empty())
                || (!operator && matches!(e.max_admin_scope.as_deref(), Some("full")))
        })
    }
}

pub const KEYS_MODULE: &str = "keys";

pub use busbar_kernel_identity::operator::provider as operator_module;

pub use busbar_kernel_identity::operator::{
    principal_id as operator_principal_id, provider as operator_provider,
};

pub fn names_operator(module: &str) -> bool {
    busbar_kernel_identity::operator::names(operator_provider(), module)
}

/// The bare built-in provider names: `keys`, and the operator's word only when an admitted row is the
/// operator. Never the empty word, so a missing operator never resolves as a provider.
pub fn builtin_identity_providers() -> Vec<&'static str> {
    let op = operator_provider();
    match op.is_empty() {
        true => vec![KEYS_MODULE],
        false => vec![KEYS_MODULE, op],
    }
}

pub fn is_builtin_identity_module(module: &str) -> bool {
    builtin_identity_providers().contains(&module) || names_operator(module)
}

pub use busbar_contract::DEFAULT_MAX_ADMIN_SCOPE;

/// The effective admin chain when `auth.admin_auth` is absent (ADMIN-API r5 section 2.1):
/// `[<operator>, keys]`, the operator word read from the admitted row and never spelled here. With
/// no operator row it is `[keys]`: a closed chain in which only a key carrying an `admin` grant is
/// admitted, and with no operator no `full` principal can mint one. Never `[]` (open) and never
/// the empty word.
pub fn default_admin_auth_names() -> Vec<String> {
    let operator = operator_provider();
    (!operator.is_empty())
        .then(|| operator.to_string())
        .into_iter()
        .chain([KEYS_MODULE.to_string()])
        .collect()
}

pub fn default_admin_auth() -> Vec<AuthChainEntry> {
    default_admin_auth_names()
        .into_iter()
        .map(AuthChainEntry::bare)
        .collect()
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/no_core_oauth_root.rs"]
mod no_core_oauth_root;
