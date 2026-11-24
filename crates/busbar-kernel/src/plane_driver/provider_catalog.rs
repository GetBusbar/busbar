// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Immutable native provider routing facts, resolved before a serving configuration exists.
//! No plugin, credential, destination capability or money owner is opened here.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use busbar_contract::config::UpstreamCreds;
use busbar_contract::member_set::MemberSetWords;

use crate::config::member_sets::MemberSetCfg;

/// Metadata copied from the admitted image of this exact configured instance.
#[derive(Clone, Debug)]
pub struct ProviderPlane {
    pub instance: String,
    pub image: String,
    pub protocols: BTreeSet<String>,
    pub schema: String,
    /// Where the plane keeps its own provider-backed members in its block (its D_UPSTREAM_PATH
    /// pointers, RFC 6901, each ending in its only `*`): each entry there is one member, read with
    /// core's member grammar and served by this plane alone (ROOT-TERM-CUT G4). Empty: the plane
    /// keeps none of its own.
    pub member_paths: Vec<String>,
    /// Where the plane keeps its member sets in its block (D_GROUP_PATH; none when it states none),
    /// read by the one member-set reader for its own members.
    pub group_paths: Vec<String>,
    /// The words an operator reads for the plane's member sets and members (its `noun.*` slots):
    /// every refusal and view of them is written in these.
    pub words: MemberSetWords,
    /// The capacities a request may need of one of its members (D_WANT_KEY): a set member key equal
    /// to one is read as that capacity.
    pub want_keys: Vec<String>,
    /// The plane's settings schema (D_SCHEMA), when it states one: which member keys are the
    /// plane's own ([`crate::config::member_sets::SchemaKeys`]).
    pub settings_schema: Option<String>,
    /// D_PROTOCOL_CALLER_CARRIER: per protocol word, the head fields a caller may present its own upstream key
    /// on, in preference order (BYOK-MODEL rule 1). Empty: no member of the plane can be a Caller source.
    pub caller_carriers: Vec<busbar_ports::plane::ProtocolCallerCarrier>,
}

/// Internal walk identity is separate from the configured scope used by admission/hooks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteKind {
    NamedMemberSet(String),
    DirectMember(String),
}

/// A validated member set policy plus its routing domain, never an authorization receipt.
#[derive(Clone, Debug)]
pub struct CatalogMemberSet {
    pub kind: RouteKind,
    pub config: MemberSetCfg,
}

/// The source form chooses the binding interpretation; matching a name against a live registry
/// cannot recover whether the operator wrote a deployment instance or inherited a catalog style.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderAuthSelection {
    Implicit,
    Style(String),
    Instance(String),
}

impl ProviderAuthSelection {
    pub fn as_view(&self) -> crate::auth_bindings::ProviderAuth<'_> {
        match self {
            Self::Implicit => crate::auth_bindings::ProviderAuth::None,
            Self::Style(name) => crate::auth_bindings::ProviderAuth::Style(name),
            Self::Instance(name) => crate::auth_bindings::ProviderAuth::Instance(name),
        }
    }
}

/// One member set/member's exact native target. No secret, rate or host-origin data crosses to the plane.
#[derive(Clone, Debug)]
pub struct ResolvedMember {
    pub member: String,
    pub provider: String,
    pub auth_selection: ProviderAuthSelection,
    pub protocol: String,
    pub wire_name: String,
    pub projection: Arc<str>,
    pub base_path: String,
    pub params: Vec<(Box<str>, Box<str>)>,
    pub credential_mode: UpstreamCreds,
    /// BYOK-MODEL rules 1-2: for a Caller-source member (`credential_mode` passthrough) the one carrier the
    /// caller's upstream key is read from, fixed at assembly (`auth_bindings::caller_source::assemble`); `None`
    /// for every other member. Never chosen per request.
    pub caller_carrier: Option<crate::auth_bindings::caller_source::CallerCarrier>,
    pub max_concurrent: Option<usize>,
    pub max_requests: i64,
    pub attempt_timeout_ms: Option<u64>,
    pub context_max: Option<usize>,
    pub resource: Option<Box<str>>,
    /// The provider entry's `health:` block (docs/configuration.md "Health probing"), what the member's
    /// probe runs by. None: the entry states none (the documented `mode: none`), or the provider is keyless
    /// (`api_key: none`), which is never probed whatever its block says.
    pub health: Option<crate::config::providers::HealthCfg>,
}

/// Only root can join these facts to actual routes, NativeBindings and admission owners.
#[derive(Clone, Debug)]
pub struct CatalogPlan {
    pub instance: String,
    pub image: String,
    /// The plane's words for its member sets and members ([`ProviderPlane::words`]).
    pub(crate) words: MemberSetWords,
    pub(crate) member_sets: BTreeMap<String, CatalogMemberSet>,
    pub(crate) selectors: BTreeMap<String, String>,
    pub(crate) targets: BTreeMap<(String, String), ResolvedMember>,
}

impl CatalogPlan {
    pub fn member_sets(&self) -> &BTreeMap<String, CatalogMemberSet> {
        &self.member_sets
    }

    /// The words an operator reads for this plane's member sets and members.
    pub fn words(&self) -> MemberSetWords {
        self.words
    }

    /// Resolve only an authored member set or member name. Unknown/empty input grants no default route.
    pub fn select(&self, configured: &str) -> Option<&str> {
        self.selectors.get(configured).map(String::as_str)
    }

    pub fn target(&self, member_set: &str, qualified_member: &str) -> Option<&ResolvedMember> {
        self.targets
            .get(&(member_set, qualified_member) as &dyn TargetKey)
    }

    pub fn targets(&self) -> &BTreeMap<(String, String), ResolvedMember> {
        &self.targets
    }

    pub fn auth_members(&self) -> impl Iterator<Item = crate::auth_bindings::MemberView<'_>> {
        self.targets
            .values()
            .map(move |target| crate::auth_bindings::MemberView {
                member: &target.member,
                plane: &self.instance,
                image: &self.image,
                provider: &target.provider,
                wire_format: Some(&target.protocol),
            })
    }
}

pub type ProviderCatalogs = BTreeMap<String, CatalogPlan>;

/// Resolved once per configuration (off the request path).
pub use crate::off_path::plane_provider_catalog::{reached_providers, resolve};

/// A target's (walk key, qualified member) as borrowed text, so a lookup needs no owned key.
trait TargetKey {
    fn key(&self) -> (&str, &str);
}

impl TargetKey for (String, String) {
    fn key(&self) -> (&str, &str) {
        (&self.0, &self.1)
    }
}

impl TargetKey for (&str, &str) {
    fn key(&self) -> (&str, &str) {
        (self.0, self.1)
    }
}

impl<'a> Borrow<dyn TargetKey + 'a> for (String, String) {
    fn borrow(&self) -> &(dyn TargetKey + 'a) {
        self
    }
}

// Ordered as the owned tuple orders: walk key first, then member.
impl PartialEq for dyn TargetKey + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for dyn TargetKey + '_ {}

impl PartialOrd for dyn TargetKey + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for dyn TargetKey + '_ {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.key().cmp(&other.key())
    }
}
