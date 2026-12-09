// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The MIN-3 config keys: the top-level `upstreams:` section with each entry's `auth` and `upstream_credentials`,
//! per-instance `insecure_transport`, and the auth `provisioning:` block (IF §12.1, §12.18, §12.29;
//! TRANSPORT-SECURITY-POLICY §4). Every key is additive (PRD-4: a 1.5.5 config parses unchanged). W1-K7 parses the
//! upstreams section and `insecure_transport` into [`RootCfg::min3`](super::RootCfg::min3) at load
//! ([`parse_min3`], called by `config::resolve`, which also refuses a registration's `passthrough` outside the catalog
//! planes through `passthrough_registrations`);
//! There is no per-instance `limits` key and no `routes` section: an instance
//! runs at its kind's defaults, and the plugin's settled LIMITS answer is applied in memory at its open.

use std::collections::{BTreeMap, BTreeSet};

use busbar_contract::config::outbound_styles::Settings;
use busbar_contract::config::UpstreamCreds;
use busbar_contract::json::{
    self, JsonContainerTrait as _, JsonValueTrait as _, Map as JsonMap, Value as JsonValue,
};
use busbar_contract::secret_ref::{SecretRef, Sugars};
use busbar_contract::yaml::{Value as YamlValue, ValueExt};
use serde::Deserialize;

use super::DeployCfg;

/// Every MIN-3 key of one config load, carried on [`RootCfg::min3`](super::RootCfg::min3). Empty (the default)
/// for a config that writes none of them.
#[derive(Clone, PartialEq, Eq)]
pub struct Min3Config {
    /// Checked host outbound credential custody policy (IF §12.18).
    pub outbound: crate::custody::CredPolicy,
    /// Checked host refresh interval (IF §8.3), never a plugin setting.
    pub unknown_key_refresh_s: u64,
    /// Explicit issued-kind grants keyed by configured auth instance, never image name.
    pub issued_kinds: BTreeMap<Box<str>, BTreeSet<Box<str>>>,
    /// The checked core-owned `auth.verdict_cache` policy (IF §12.28).
    pub verdict_cache: crate::auth::verdicts::VerdictPolicy,
    /// The checked `auth.one_time_tokens` bounds on unused one-time tokens.
    pub ticket_caps: crate::auth::native_ticket::TicketCaps,
    /// `identity-providers.<name>.provisioning`, by configured auth instance name (IF §12.29).
    pub provisioning: BTreeMap<Box<str>, ProvisioningCfg>,
    /// `<kind>.<name>.insecure_transport`, by (kind section, configured instance name) (TRANSPORT-SECURITY-POLICY
    /// §4); absent = verified TLS only. Read into `InstanceLimits.accept` by `appbuild::instance_limits`.
    pub insecure_transport: InsecureTransportMap,
    /// `<kind>.<name>.private_reach` (H-OUTBOUND-AUTHZ §3.10), by (kind section, configured instance name): the exact
    /// origins the instance may reach at a private or loopback address; absent = no lift. Read into
    /// `InstanceSpec::private_reach` by `appbuild::instance_reach`.
    pub private_reach: PrivateReachMap,
    /// `<plane instance>.routes.<id>.auth_instances` (IF §12.11 "Route credential header", arm 1): the
    /// operator's explicit effective chain of one plane route, by (plane instance, route id), in the
    /// order written. Checked against the opened auth instances where routes are assembled.
    pub route_auth_instances: RouteAuthInstances,
    /// `<plane instance>.routes.<id>.audience` (D6, DESIGN-REFINE §17): the RFC 8707 resource a route is
    /// bound to, by (plane instance, route id); the only place core reads a plane's audience from. A
    /// plane's migrate states an older audience word here (a legacy root it adopts).
    pub route_audiences: RouteAudiences,
    /// Explicit unread-output permissions per configured plane instance and route; absent means deny.
    pub route_unread_output: RouteUnreadOutput,
    /// `<plane instance>.routes.<id>.media.listen` (D-MEDIA-GENERIC-PATH G1): the address a route's datagram
    /// sessions bind their ports on (port 0 each), by (plane instance, route id). An IP address alone; absent =
    /// the route has no datagram listener, so it opens no media session.
    pub route_media: RouteMediaListens,
    /// The top-level `trust:` approvals (IF §12.10 TRUST_APPROVAL, §12.14), each read by the one reader of an
    /// approval ([`crate::trust::plane_book::approval_entry`]): by plane section key, then configured upstream.
    /// What the boot admits each plane instance's counterparties with. Public material, never logged.
    pub trust: TrustEntries,
    /// HOOKS-ATTACH: every registration of each plane instance (each member at the registration
    /// pointers its plane declares, `D_UPSTREAM_PATH`), by instance, with its own `hooks:` attach
    /// list as the read lifted it ([`lift_registration_hooks`]; empty: it attaches none). What a
    /// native seat's hook tables attach per registration (`off_path::plane_native_hooks`).
    pub registration_hooks: RegistrationLists,
}

/// [`Min3Config::registration_hooks`]: by plane instance, then registration (member) name.
pub type RegistrationLists = BTreeMap<String, BTreeMap<String, Vec<String>>>;

/// `trust.<section key>.<upstream>` approvals, judged.
pub type TrustEntries = BTreeMap<String, BTreeMap<String, crate::trust::section::TrustEntry>>;

/// `trust.<section>`'s approvals as the document carries them, each read by
/// [`crate::trust::plane_book::approval_entry`] (its refusal verbatim).
///
/// # Errors
/// The first approval the reader refuses.
pub fn trust_entries(
    section: &str,
    approvals: &BTreeMap<String, YamlValue>,
) -> Result<BTreeMap<String, crate::trust::section::TrustEntry>, String> {
    approvals
        .iter()
        .map(|(upstream, written)| {
            let at = format!("trust.{section}.{upstream}");
            let value =
                json::to_value(written).map_err(|_| format!("`{at}` is not a trust approval"))?;
            Ok((
                upstream.clone(),
                crate::trust::plane_book::approval_entry(&at, &value)?,
            ))
        })
        .collect()
}

fn parse_trust(deploy: &DeployCfg) -> Result<TrustEntries, Vec<String>> {
    let mut out = TrustEntries::new();
    let mut refused = Vec::new();
    for (section, approvals) in &deploy.trust {
        match trust_entries(section, approvals) {
            Ok(entries) => {
                out.insert(section.clone(), entries);
            }
            Err(why) => refused.push(why),
        }
    }
    if refused.is_empty() {
        Ok(out)
    } else {
        Err(refused)
    }
}

/// `routes.<id>.auth_instances` by (plane instance name, route id).
pub type RouteAuthInstances = BTreeMap<(Box<str>, u32), Vec<Box<str>>>;

/// `routes.<id>.audience` by (plane instance name, route id).
pub type RouteAudiences = BTreeMap<(Box<str>, u32), Box<str>>;

/// Explicit unread-output grants, keyed by configured plane instance, then route id.
pub type RouteUnreadOutput = BTreeMap<Box<str>, BTreeSet<u32>>;

/// `routes.<id>.media.listen` by (plane instance name, route id).
pub type RouteMediaListens = BTreeMap<(Box<str>, u32), std::net::IpAddr>;

/// Every plane section's `routes`, read: explicit chains, audiences, unread-output grants, media listeners.
type PlaneRoutesRead = (
    RouteAuthInstances,
    RouteAudiences,
    RouteUnreadOutput,
    RouteMediaListens,
);

/// One `routes.<id>` entry as written: core's route keys, each optional.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteKeys {
    #[serde(default)]
    auth_instances: Option<Vec<String>>,
    #[serde(default)]
    audience: Option<String>,
    #[serde(default)]
    allow_unread_output: bool,
    #[serde(default)]
    media: Option<RouteMediaKeys>,
}

/// One `routes.<id>.media` entry as written: the address the route's datagram sessions bind on.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteMediaKeys {
    listen: String,
}

/// A `routes.<id>.media.listen` value: an IP address alone (no port, no name, no brackets). Core binds one
/// port per datagram session (port 0) on it, so a written port could only be ignored, and is refused instead.
fn media_listen(written: &str) -> Option<std::net::IpAddr> {
    written.parse().ok()
}

/// The top-level key plane instance `instance`'s section is written under (its root term, DESIGN-REFINE
/// G2): what a refusal's path names.
fn section_key<'a>(deploy: &'a DeployCfg, instance: &'a str) -> &'a str {
    deploy
        .grammar
        .get()
        .map_or(instance, |grammar| grammar.section_key_of(instance))
}

/// Parses every plane section's lifted `routes` ([`super::DeployCfg::plane_routes`]): a map of route id
/// (a decimal route number) to `{ auth_instances: [<auth instance name>, ...], audience: <uri>, allow_unread_output: <bool> }`, each
/// key optional. A written `auth_instances` names at least one instance, no repeats; whether each name is
/// an opened auth instance that reads the route's credential header is judged where the routes are
/// assembled, against the instances actually opened. A written `audience` is an RFC 8707 resource
/// indicator ([`super::prepass::is_resource_indicator`]): an audience no token can name is refused, never
/// served unbound. Unread output is denied unless the route explicitly writes `allow_unread_output: true`.
/// A written `media` is `{ listen: <ip> }` ([`media_listen`]): anything else is refused naming the path.
fn parse_plane_routes(deploy: &DeployCfg) -> Result<PlaneRoutesRead, Vec<String>> {
    let mut out = RouteAuthInstances::new();
    let mut audiences = RouteAudiences::new();
    let mut unread_output = RouteUnreadOutput::new();
    let mut media = RouteMediaListens::new();
    let mut refused = Vec::new();
    for (plane, written) in &deploy.plane_routes {
        // A refusal names the path the operator wrote: the plane's section key.
        let key = section_key(deploy, plane);
        let routes: BTreeMap<String, RouteKeys> =
            match busbar_contract::yaml::from_value(written.clone()) {
                Ok(routes) => routes,
                Err(error) => {
                    refused.push(format!("{key}.routes: {error}"));
                    continue;
                }
            };
        for (id, keys) in routes {
            let Ok(route) = id.parse::<u32>() else {
                refused.push(format!("{key}.routes.{id}: a route id is a route number"));
                continue;
            };
            if keys.allow_unread_output {
                unread_output
                    .entry(plane.as_str().into())
                    .or_default()
                    .insert(route);
            }
            if let Some(written) = keys.media {
                match media_listen(&written.listen) {
                    Some(ip) => {
                        media.insert((plane.as_str().into(), route), ip);
                    }
                    None => refused.push(format!(
                        "{key}.routes.{id}.media.listen must be an IP address with no port: each datagram \
                         session binds its own port on it"
                    )),
                }
            }
            if let Some(audience) = keys.audience {
                if super::prepass::is_resource_indicator(&audience) {
                    audiences.insert((plane.as_str().into(), route), audience.into_boxed_str());
                } else {
                    refused.push(format!(
                        "{key}.routes.{id}.audience must be an absolute http(s) URI naming a host, \
                         with no fragment (RFC 8707 section 2)"
                    ));
                }
            }
            let Some(written) = keys.auth_instances else {
                continue;
            };
            let mut names: Vec<Box<str>> = Vec::with_capacity(written.len());
            for name in written {
                if names.iter().any(|known| **known == *name) {
                    refused.push(format!(
                        "{key}.routes.{id}.auth_instances names '{name}' twice"
                    ));
                }
                names.push(name.into_boxed_str());
            }
            if names.is_empty() {
                refused.push(format!(
                    "{key}.routes.{id}.auth_instances must name at least one auth instance"
                ));
            }
            out.insert((plane.as_str().into(), route), names);
        }
    }
    if refused.is_empty() {
        Ok((out, audiences, unread_output, media))
    } else {
        Err(refused)
    }
}

impl Default for Min3Config {
    fn default() -> Self {
        Self {
            outbound: crate::custody::CredPolicy::DEFAULT,
            unknown_key_refresh_s: 30,
            issued_kinds: BTreeMap::new(),
            verdict_cache: Default::default(),
            ticket_caps: Default::default(),
            provisioning: BTreeMap::new(),
            insecure_transport: BTreeMap::new(),
            private_reach: BTreeMap::new(),
            route_auth_instances: BTreeMap::new(),
            route_audiences: BTreeMap::new(),
            route_unread_output: BTreeMap::new(),
            route_media: BTreeMap::new(),
            trust: BTreeMap::new(),
            registration_hooks: BTreeMap::new(),
        }
    }
}

/// Per-instance `insecure_transport`, by (kind section, configured instance name).
pub type InsecureTransportMap = BTreeMap<(Box<str>, Box<str>), InsecureTransport>;

/// Per-instance `private_reach`, by (kind section, configured instance name).
pub type PrivateReachMap = BTreeMap<(Box<str>, Box<str>), Box<[busbar_ports::binder::ReachOrigin]>>;

/// The MIN-3 keys of one `upstreams.<name>` entry (the rest of the entry is W1-K1's `UpstreamDef`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct UpstreamCfg {
    /// Opaque configured rate identity; omitted/null means no selected resource.
    pub resource: Option<Box<str>>,
    /// `upstreams.<name>.auth`: the operator form or one core-vocabulary form (IF §12.18 upstream bindings).
    pub auth: Option<UpstreamAuthCfg>,
    /// `upstreams.<name>.upstream_credentials`; None = derived from the binding (IF §12.18 round 22).
    pub upstream_credentials: Option<UpstreamCreds>,
}

/// `upstreams.<name>.auth` as written, with its optional `cache_max_s`.
#[derive(Clone, PartialEq, Eq)]
pub struct UpstreamAuthCfg {
    pub form: UpstreamAuthForm,
    pub cache_max_s: Option<u32>,
    /// H-OUTBOUND-AUTHZ §3.10: the implicit `upstream-<n>-outbound` instance's own core keys, written inside a
    /// `connection` form and taken off it by core (never forwarded to the auth image). Empty for every other form.
    pub implicit: ImplicitKeys,
}

/// The core-owned instance keys a `connection` form may carry for the implicit instance core opens for it: its
/// `private_reach` and its `insecure_transport`, judged as the same keys beside a `module` are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImplicitKeys {
    /// `connection.private_reach`, parsed ([`private_reach_of`]); empty = no lift.
    pub private_reach: Box<[busbar_ports::binder::ReachOrigin]>,
    /// `connection.insecure_transport`, judged ([`insecure_transport_at`]); None = verified TLS only.
    pub insecure_transport: Option<InsecureTransport>,
}

/// The forms of `upstreams.<name>.auth` (IF §12.18): an auth instance name, or exactly one core-vocabulary form.
// No `Debug`: the form carries URLs (credential typecheck `printable-url`).
#[derive(Clone, PartialEq, Eq)]
pub enum UpstreamAuthForm {
    /// `auth: <auth instance name>`.
    Instance(Box<str>),
    /// `auth: {bearer: <secret ref>}`.
    Bearer(SecretRef),
    /// `auth: {api_key: {header, secret}}`.
    ApiKey { header: Box<str>, secret: SecretRef },
    /// `auth: {token_exchange: {token_url, resource, subject_token, subject_token_type?}}` (RFC 8693).
    TokenExchange {
        token_url: Box<str>,
        resource: Box<str>,
        subject_token: SecretRef,
        subject_token_type: Option<Box<str>>,
    },
    /// `auth: {connection: {redirect_uri, credential?, <the connection style's keys>..}}`. Core owns
    /// `redirect_uri` (its path is the connect callback), `credential` (the secret seam) and the `resource`
    /// default (the registration's URL, added at binding); every other key (`issuer`, `issuers`, `client_id`,
    /// `authorization_endpoint`, `scopes`, ..) is the auth image's, forwarded verbatim and never read here.
    Connection {
        redirect_uri: Box<str>,
        credential: Option<SecretRef>,
        /// Every key but `credential` (and but a `null` value), as one JSON object text in the opaque
        /// carrier core hands the auth instance ([`Settings::Stated`]); core reads no key of it.
        settings: Settings,
    },
}

/// `identity-providers.<name>.provisioning` (IF §12.29).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningCfg {
    pub clients: Vec<Box<str>>,
    /// Absent = no CA-5 hold.
    pub link: Option<ProvisioningLink>,
    pub guard: ProvisioningGuard,
}

/// `provisioning.link`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningLink {
    pub index: Box<str>,
    pub auth: Vec<Box<str>>,
    pub refresh_ms: u32,
}

/// `provisioning.guard`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningGuard {
    pub max: u32,
    pub window_s: u64,
}

/// Parses every MIN-3 key of `deploy`; Err = every refusal text of every key (core text naming the key's path
/// in the file; an `insecure_transport` refusal is BUSBAR-3163). Every key is additive: a 1.5.5-shaped document
/// carries none of them and parses to the empty config.
///
/// `insecure_transport` sits beside `module` in an instance block of any kind (`store`,
/// `secrets.<name>`, `identity-providers.<name>`, `hooks.<name>`, `export.<name>`;
/// TRANSPORT-SECURITY-POLICY §4). The typed section structs keep it as written, so the grammar admits it
/// and the authoring view writes it back; it is never part of an instance's `settings`, the only bag a
/// plugin is bound from, so it is stripped before binding by construction. It is keyed here by (the
/// section word, the configured instance name); the store is (`store`, `store`).
///
/// A plane instance takes it from its own top-level section (AGREED 2026-11-16 ~19:05Z), beside its
/// registrations: the pre-pass lifts it off the section ([`DeployCfg::plane_insecure_transport`]) before
/// the plane sees its bag, and it is judged here by the same grammar. The section word of a plane is
/// its instance name, so a plane is keyed (`<instance>`, `<instance>`) and a refusal names
/// `<instance>.insecure_transport`.
pub fn parse_min3(deploy: &DeployCfg) -> Result<Min3Config, Vec<String>> {
    let mut refused = Vec::new();
    let insecure_transport = kept(parse_insecure_transport(deploy), &mut refused);
    let private_reach = kept(parse_private_reach(deploy), &mut refused);
    let provisioning = kept(parse_provisioning(deploy), &mut refused);
    let issued_kinds = kept(parse_issued_kinds(deploy), &mut refused);
    let (route_auth_instances, route_audiences, route_unread_output, route_media) =
        kept(parse_plane_routes(deploy), &mut refused);
    let trust = kept(parse_trust(deploy), &mut refused);
    let outbound = kept(
        deploy
            .auth
            .as_ref()
            .map_or_else(Default::default, |auth| auth.outbound)
            .resolve()
            .map_err(|why| vec![why.to_owned()]),
        &mut refused,
    );
    let verdict_cache = kept(
        deploy
            .auth
            .as_ref()
            .map_or_else(Default::default, |auth| auth.verdict_cache)
            .resolve()
            .map_err(|why| vec![why.to_owned()]),
        &mut refused,
    );
    let ticket_caps = kept(
        deploy
            .auth
            .as_ref()
            .map_or_else(Default::default, |auth| auth.one_time_tokens)
            .resolve()
            .map_err(|why| vec![why.to_owned()]),
        &mut refused,
    );
    if !refused.is_empty() {
        return Err(refused);
    }
    Ok(Min3Config {
        outbound,
        unknown_key_refresh_s: deploy
            .auth
            .as_ref()
            .map_or(30, |auth| auth.unknown_key_refresh_s)
            .max(5),
        issued_kinds,
        verdict_cache,
        ticket_caps,
        provisioning,
        insecure_transport,
        private_reach,
        route_auth_instances,
        route_audiences,
        route_unread_output,
        route_media,
        trust,
        registration_hooks: registration_lists(deploy),
    })
}

/// [`Min3Config::registration_hooks`]: each plane instance's registrations at the registration
/// pointers its plane declares, each with the list the read lifted off it (keyed `<term>/<member>`,
/// [`lift_registration_hooks`]); a registration writing no `hooks` holds an empty list.
fn registration_lists(deploy: &DeployCfg) -> RegistrationLists {
    let mut lists = RegistrationLists::new();
    for (instance, section) in &deploy.instance_sections {
        let pointers = deploy
            .grammar
            .get()
            .map_or(&[][..], |grammar| grammar.registration_paths_of(instance));
        let mut members: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for pointer in pointers {
            let Some(parent) = registration_parent(pointer) else {
                continue;
            };
            let Some(entries) = parent
                .iter()
                .try_fold(section, |node, token| node.get(token.as_str()))
                .and_then(ValueExt::as_mapping)
            else {
                continue;
            };
            for (member, _) in entries {
                if let Some(member) = member.as_str() {
                    members.entry(member.to_owned()).or_default();
                }
            }
        }
        for (key, listed) in deploy
            .plane_registration_hooks
            .get(instance)
            .into_iter()
            .flatten()
        {
            let member = key
                .split_once('/')
                .map_or(key.as_str(), |(_, member)| member);
            members.insert(member.to_owned(), listed.clone());
        }
        if !members.is_empty() {
            lists.insert((*instance).to_owned(), members);
        }
    }
    lists
}

/// Grant -> the issued kinds it may mint.
type IssuedKinds = BTreeMap<Box<str>, BTreeSet<Box<str>>>;

fn parse_issued_kinds(deploy: &DeployCfg) -> Result<IssuedKinds, Vec<String>> {
    let mut grants = BTreeMap::new();
    let mut refused = Vec::new();
    for (name, provider) in &deploy.identity_providers {
        let Some(kinds) = &provider.issued_kinds else {
            continue;
        };
        let mut unique = BTreeSet::new();
        for kind in kinds {
            if kind.trim().is_empty() || !unique.insert(kind.clone()) {
                refused.push(format!(
                    "identity-providers.{name}.issued_kinds: expected distinct nonblank kind names"
                ));
            }
        }
        grants.insert(name.as_str().into(), unique);
    }
    if refused.is_empty() {
        Ok(grants)
    } else {
        Err(refused)
    }
}

/// The parsed value, or its default with its refusals appended to `refused`.
fn kept<T: Default>(parsed: Result<T, Vec<String>>, refused: &mut Vec<String>) -> T {
    parsed.unwrap_or_else(|mut why| {
        refused.append(&mut why);
        T::default()
    })
}

/// One instance block that may carry `insecure_transport` beside `module`.
struct Block<'a> {
    /// The section word (`store`, `secrets`, `identity-providers`, `hooks`, `export`, or a plane's
    /// instance name, which is its section).
    section: &'a str,
    /// The configured instance name (`store` for the one store).
    name: &'a str,
    /// The block's path in the file, as a refusal names it (`store`, `secrets.<module>`).
    path: String,
    insecure_transport: Option<&'a YamlValue>,
    /// The block's `private_reach` as written; None for a provider and a plane (neither carries the key).
    private_reach: Option<&'a YamlValue>,
}

/// Every instance block of `deploy` that carries the two core keys, in section order then name order.
fn blocks(deploy: &DeployCfg) -> Vec<Block<'_>> {
    // The store's section word and its one instance name (`appbuild::STORE_INSTANCE`).
    const STORE_INSTANCE: &str = "store";
    let mut out = Vec::new();
    if let Some(store) = &deploy.store {
        out.push(Block {
            section: STORE_INSTANCE,
            name: STORE_INSTANCE,
            path: STORE_INSTANCE.to_owned(),
            insecure_transport: store.insecure_transport.as_ref(),
            private_reach: store.private_reach.as_ref(),
        });
    }
    for (name, secret) in &deploy.secrets {
        out.push(Block {
            section: "secrets",
            name: name.as_str(),
            path: format!("secrets.{name}"),
            insecure_transport: secret.insecure_transport.as_ref(),
            private_reach: secret.private_reach.as_ref(),
        });
    }
    for (name, def) in &deploy.identity_providers {
        out.push(Block {
            section: "identity-providers",
            name: name.as_str(),
            path: format!("identity-providers.{name}"),
            insecure_transport: def.insecure_transport.as_ref(),
            private_reach: def.private_reach.as_ref(),
        });
    }
    for (name, def) in &deploy.hooks {
        out.push(Block {
            section: "hooks",
            name: name.as_str(),
            path: format!("hooks.{name}"),
            insecure_transport: def.insecure_transport.as_ref(),
            private_reach: def.private_reach.as_ref(),
        });
    }
    for (name, def) in &deploy.export {
        out.push(Block {
            section: "export",
            name: name.as_str(),
            path: format!("export.{name}"),
            insecure_transport: def.insecure_transport.as_ref(),
            private_reach: def.private_reach.as_ref(),
        });
    }
    // A provider's own acceptance is that of the outbound auth binding core opens for it (`<p>-outbound`),
    // keyed (`providers`, `<p>`); its loopback-only rule needs the resolved `token_url`
    // ([`provider_acceptance_refusal`]).
    let mut providers: Vec<_> = deploy
        .providers
        .iter()
        .filter_map(|(name, def)| Some((name.as_str(), def.insecure_transport.as_ref()?)))
        .collect();
    providers.sort_by_key(|(name, _)| *name);
    for (name, written) in providers {
        out.push(Block {
            section: PROVIDERS_SECTION,
            name,
            path: format!("providers.{name}"),
            insecure_transport: Some(written),
            private_reach: None,
        });
    }
    for (name, written) in &deploy.plane_insecure_transport {
        out.push(Block {
            section: name.as_str(),
            name: name.as_str(),
            path: section_key(deploy, name).to_owned(),
            insecure_transport: Some(written),
            private_reach: None,
        });
    }
    out
}

/// Parses `upstreams.<name>.auth` and `upstreams.<name>.upstream_credentials` (consumers W1-K1, W1-K6): an
/// upstream with neither key has no entry. An entry that is not a map is left to
/// [`crate::upstreams::ConfiguredUpstreams::from_config`], which refuses it with the rest of the entry grammar.
/// The auth form's secret reference is read under `sugars`, the grammar of the read the entry belongs to.
pub fn parse_upstream_entry(
    at: &str,
    entry: &JsonValue,
    sugars: &Sugars,
) -> Result<UpstreamCfg, Vec<String>> {
    let mut refused = Vec::new();
    let Some(map) = entry.as_object() else {
        return Err(vec![format!("{at}: a registration must be an object")]);
    };
    let resource = match map.get(&"resource").filter(|value| !value.is_null()) {
        None => None,
        Some(value) => match value
            .as_str()
            .filter(|text| super::groups::valid_selected_identifier(text))
        {
            Some(text) => Some(text.into()),
            None => {
                refused.push(format!("{at}.resource must be a nonempty string of at most 128 UTF-8 bytes without controls"));
                None
            }
        },
    };
    let auth = match map.get(&"auth").filter(|v| !v.is_null()) {
        None => None,
        Some(value) => match upstream_auth(at, value, sugars) {
            Ok(auth) => Some(auth),
            Err(why) => {
                refused.push(why);
                None
            }
        },
    };
    let upstream_credentials = match map.get(&"upstream_credentials").filter(|v| !v.is_null()) {
        None => None,
        Some(value) => match json::from_value::<UpstreamCreds>(value) {
            Ok(creds) => Some(creds),
            Err(e) => {
                refused.push(format!(
                        "`{at}.upstream_credentials` is not one of `own`, `passthrough` or `connection`: {e}"
                    ));
                None
            }
        },
    };
    if refused.is_empty() {
        Ok(UpstreamCfg {
            resource,
            auth,
            upstream_credentials,
        })
    } else {
        Err(refused)
    }
}

/// The core-vocabulary forms of `upstreams.<name>.auth` (IF §12.18), as a refusal lists them.
const AUTH_FORMS: &str = "`bearer`, `api_key`, `token_exchange` or `connection`";

/// `upstreams.<name>.auth` (`at` = `upstreams.<name>`): an auth instance name, or a map with exactly one
/// core-vocabulary form and an optional `cache_max_s`. No refusal repeats a value (URLs and references stay out).
fn upstream_auth(at: &str, value: &JsonValue, sugars: &Sugars) -> Result<UpstreamAuthCfg, String> {
    if let Some(instance) = value.as_str() {
        if instance.is_empty() || instance.trim() != instance {
            return Err(format!(
                "`{at}.auth` names no auth instance: write the instance's exact name, or a map with exactly one \
                 of {AUTH_FORMS}"
            ));
        }
        return Ok(UpstreamAuthCfg {
            form: UpstreamAuthForm::Instance(instance.into()),
            cache_max_s: None,
            implicit: ImplicitKeys::default(),
        });
    }
    let Some(map) = value.as_object() else {
        return Err(format!(
            "`{at}.auth` must be an auth instance name or a map with exactly one of {AUTH_FORMS} (and an \
             optional `cache_max_s`)"
        ));
    };
    let mut cache_max_s = None;
    let mut forms: Vec<(&str, &JsonValue)> = Vec::new();
    for (key, form) in map {
        match key {
            "cache_max_s" => match form.as_u64().and_then(|s| u32::try_from(s).ok()) {
                Some(seconds) if seconds > 0 => cache_max_s = Some(seconds),
                _ => {
                    return Err(format!(
                        "`{at}.auth.cache_max_s` must be a whole number of seconds, 1 to {}",
                        u32::MAX
                    ))
                }
            },
            "bearer" | "api_key" | "token_exchange" | "connection" => {
                forms.push((key, form));
            }
            other => {
                return Err(format!(
                    "`{at}.auth.{other}` is not an upstream auth form; the forms are {AUTH_FORMS}"
                ))
            }
        }
    }
    let &[(word, form)] = forms.as_slice() else {
        return Err(format!(
            "`{at}.auth` states {} forms; state exactly one of {AUTH_FORMS}",
            forms.len()
        ));
    };
    let mut implicit = ImplicitKeys::default();
    let form = match word {
        "bearer" => UpstreamAuthForm::Bearer(auth_secret(at, "bearer", Some(form), sugars)?),
        "api_key" => {
            let m = form_map(at, word, form, &["header", "secret"])?;
            UpstreamAuthForm::ApiKey {
                header: auth_text(at, "api_key.header", m.get(&"header"))?,
                secret: auth_secret(at, "api_key.secret", m.get(&"secret"), sugars)?,
            }
        }
        "token_exchange" => {
            let m = form_map(
                at,
                word,
                form,
                &[
                    "token_url",
                    "resource",
                    "subject_token",
                    "subject_token_type",
                ],
            )?;
            UpstreamAuthForm::TokenExchange {
                token_url: auth_text(at, "token_exchange.token_url", m.get(&"token_url"))?,
                resource: auth_text(at, "token_exchange.resource", m.get(&"resource"))?,
                subject_token: auth_secret(
                    at,
                    "token_exchange.subject_token",
                    m.get(&"subject_token"),
                    sugars,
                )?,
                subject_token_type: match m.get(&"subject_token_type") {
                    None => None,
                    Some(value) if value.is_null() => None,
                    some => Some(auth_text(at, "token_exchange.subject_token_type", some)?),
                },
            }
        }
        _ => {
            // H-OUTBOUND-AUTHZ §3.10: the implicit instance's own `private_reach` and `insecure_transport`, taken
            // off the form by core and applied to the instance it opens; never part of the forwarded settings.
            implicit = implicit_keys(at, form)?;
            // Core owns `redirect_uri`, `credential`, the implicit instance's two keys above and the `resource`
            // default; every other key is the connection style's, forwarded verbatim (F13: core types none of them).
            let Some(m) = form.as_object() else {
                return Err(format!(
                    "`{at}.auth.connection` must be a map of `redirect_uri`, an optional `credential` and the \
                     connection style's settings"
                ));
            };
            let redirect_uri = auth_text(at, "connection.redirect_uri", m.get(&"redirect_uri"))?;
            let credential = match m.get(&"credential") {
                None => None,
                Some(value) if value.is_null() => None,
                some => Some(auth_secret(at, "connection.credential", some, sugars)?),
            };
            let mut entries = Vec::new();
            for (key, value) in m {
                if key == "credential"
                    || key == IMPLICIT_PRIVATE_REACH
                    || key == IMPLICIT_INSECURE_TRANSPORT
                    || value.is_null()
                {
                    continue;
                }
                let (Ok(key_text), Ok(value_text)) = (json::to_string(key), json::to_string(value))
                else {
                    return Err(format!(
                        "`{at}.auth.connection.{key}` cannot be written as a setting"
                    ));
                };
                entries.push(format!("{key_text}:{value_text}"));
            }
            UpstreamAuthForm::Connection {
                redirect_uri,
                credential,
                settings: Settings::Stated(format!("{{{}}}", entries.join(",")).into()),
            }
        }
    };
    Ok(UpstreamAuthCfg {
        form,
        cache_max_s,
        implicit,
    })
}

/// The `connection` form's key for its implicit instance's `private_reach` (core's, never forwarded).
pub const IMPLICIT_PRIVATE_REACH: &str = "private_reach";

/// The `connection` form's key for its implicit instance's `insecure_transport` (core's, never forwarded).
pub const IMPLICIT_INSECURE_TRANSPORT: &str = "insecure_transport";

/// The implicit instance's core keys a `connection` form states (`at` = `upstreams.<name>`): `private_reach`
/// read by [`private_reach_of`] (BUSBAR-3166) and `insecure_transport` by [`insecure_transport_at`] (BUSBAR-3163),
/// each naming `<at>.auth.connection.<key>`. Absent or `null`: none.
fn implicit_keys(at: &str, form: &JsonValue) -> Result<ImplicitKeys, String> {
    let path = format!("{at}.auth.connection");
    let Some(map) = form.as_object() else {
        return Ok(ImplicitKeys::default());
    };
    let yaml = |key: &str, value: &JsonValue| {
        busbar_contract::yaml::to_value(value)
            .map_err(|_| format!("`{path}.{key}` cannot be read as configuration"))
    };
    let private_reach = match map.get(&IMPLICIT_PRIVATE_REACH) {
        None => Box::default(),
        Some(value) => private_reach_of(&path, &yaml(IMPLICIT_PRIVATE_REACH, value)?)?,
    };
    let insecure_transport = match map.get(&IMPLICIT_INSECURE_TRANSPORT) {
        None => None,
        Some(value) if value.is_null() => None,
        Some(value) => Some(insecure_transport_of(
            &path,
            &yaml(IMPLICIT_INSECURE_TRANSPORT, value)?,
        )?),
    };
    Ok(ImplicitKeys {
        private_reach,
        insecure_transport,
    })
}

/// The map of one auth form, with no key outside `keys`.
fn form_map<'a>(
    at: &str,
    word: &str,
    form: &'a JsonValue,
    keys: &[&str],
) -> Result<&'a JsonMap, String> {
    let listed = keys
        .iter()
        .map(|key| format!("`{key}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let Some(map) = form.as_object() else {
        return Err(format!("`{at}.auth.{word}` must be a map of {listed}"));
    };
    if let Some(key) = map
        .iter()
        .map(|(key, _)| key)
        .find(|key| !keys.contains(key))
    {
        return Err(format!(
            "`{at}.auth.{word}.{key}` is not a key of `{word}`; the keys are {listed}"
        ));
    }
    Ok(map)
}

/// A required non-empty string of an auth form (`key` = its path under `auth`).
fn auth_text(at: &str, key: &str, value: Option<&JsonValue>) -> Result<Box<str>, String> {
    match value.and_then(JsonValue::as_str) {
        Some(text) if !text.trim().is_empty() => Ok(text.into()),
        _ => Err(format!("`{at}.auth.{key}` must be a non-empty string")),
    }
}

/// A required secret reference of an auth form (`key` = its path under `auth`), read under `sugars` (the
/// grammar of the read the registration belongs to), so a shorthand the admitted secret modules declare
/// reads as it does everywhere else in the document; `none` names no credential, so it is refused here (an
/// upstream with no credential has no `auth`).
fn auth_secret(
    at: &str,
    key: &str,
    value: Option<&JsonValue>,
    sugars: &Sugars,
) -> Result<SecretRef, String> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Err(format!("`{at}.auth.{key}` must be a secret reference"));
    };
    match registration_secret_ref(value, sugars) {
        Ok(SecretRef::None) => Err(format!(
            "`{at}.auth.{key}` is `none`, which names no credential; drop `{at}.auth` for an upstream that takes none"
        )),
        Ok(reference) => Ok(reference),
        Err(e) => Err(format!("`{at}.auth.{key}` must be a secret reference: {e}")),
    }
}

/// One secret reference a registration writes (`auth:` forms, `command.env`, `tls.client_identity`), read
/// under `sugars`, the grammar of the read the registration belongs to: a shorthand the admitted secret modules
/// declare reads here as it reads everywhere else in the document. Read through its text, as
/// [`json::from_value`] reads a tree.
///
/// # Errors
/// The value is not a secret reference under `sugars`.
pub(crate) fn registration_secret_ref(
    value: &JsonValue,
    sugars: &Sugars,
) -> Result<SecretRef, json::Error> {
    let text = json::to_vec(value)?;
    let mut reader = json::Deserializer::from_slice(&text);
    let reference: SecretRef =
        busbar_contract::secret_ref::context::deserialize(&mut reader, sugars)?;
    reader.end()?;
    Ok(reference)
}

/// Parses every instance's `insecure_transport` (TRANSPORT-SECURITY-POLICY §4; see [`parse_min3`]): every
/// refusal is BUSBAR-3163 naming `<path>.insecure_transport[.<key>]`.
fn parse_insecure_transport(deploy: &DeployCfg) -> Result<InsecureTransportMap, Vec<String>> {
    let mut out = InsecureTransportMap::new();
    let mut refused = Vec::new();
    for block in blocks(deploy) {
        let Some(value) = block.insecure_transport else {
            continue;
        };
        match insecure_transport_of(&block.path, value) {
            Ok(accepted) => {
                out.insert((block.section.into(), block.name.into()), accepted);
            }
            Err(why) => refused.push(why),
        }
    }
    if refused.is_empty() {
        Ok(out)
    } else {
        Err(refused)
    }
}

/// Parses every instance's `private_reach` (H-OUTBOUND-AUTHZ §3.10; the instance-scoped analogue of a registration's
/// `allow_private`): a list of exact origins `https://host[:port]` (or `http://` to a loopback host), each read
/// by [`busbar_ports::binder::ReachOrigin::parse`]. Absent or `[]`: no lift. Every refusal is BUSBAR-3166 naming
/// `<path>.private_reach[<n>]`; that each entry is an origin the instance declares at `check` is judged at its
/// open (`plugin_loader::instance::judge_private_reach`), where the declared endpoints are known.
fn parse_private_reach(deploy: &DeployCfg) -> Result<PrivateReachMap, Vec<String>> {
    let mut out = PrivateReachMap::new();
    let mut refused = Vec::new();
    for block in blocks(deploy) {
        let Some(value) = block.private_reach else {
            continue;
        };
        match private_reach_of(&block.path, value) {
            Ok(origins) if origins.is_empty() => {}
            Ok(origins) => {
                out.insert((block.section.into(), block.name.into()), origins);
            }
            Err(why) => refused.push(why),
        }
    }
    if refused.is_empty() {
        Ok(out)
    } else {
        Err(refused)
    }
}

/// One `private_reach` list as written (`path` = the instance's path in the file): a list of strings, each an
/// exact origin, none repeated (an entry spelled twice in different case or with its default port is the same
/// origin and refused as repeated).
pub(crate) fn private_reach_of(
    path: &str,
    value: &YamlValue,
) -> Result<Box<[busbar_ports::binder::ReachOrigin]>, String> {
    use busbar_ports::binder::ReachOrigin;
    let at = format!("{path}.private_reach");
    if value.is_null() {
        return Ok(Box::default());
    }
    let Some(items) = value.as_sequence() else {
        return Err(format!(
            "BUSBAR-3166: {at} must be a list of exact origins, for example [\"https://idp.internal:8443\"]"
        ));
    };
    let mut origins: Vec<ReachOrigin> = Vec::with_capacity(items.len());
    for (n, item) in items.iter().enumerate() {
        let Some(written) = item.as_str() else {
            return Err(format!(
                "BUSBAR-3166: {at}[{n}] must be an origin written as text, `https://host[:port]`"
            ));
        };
        let origin =
            ReachOrigin::parse(written).map_err(|why| format!("BUSBAR-3166: {at}[{n}]: {why}"))?;
        if origins.contains(&origin) {
            return Err(format!(
                "BUSBAR-3166: {at}[{n}] repeats the origin {origin}; name each origin once"
            ));
        }
        origins.push(origin);
    }
    Ok(origins.into_boxed_slice())
}

/// One `insecure_transport` object as written (`path` = the instance's path in the file).
fn insecure_transport_of(path: &str, value: &YamlValue) -> Result<InsecureTransport, String> {
    insecure_transport_at(&format!("{path}.insecure_transport"), value)
}

/// The section word a provider's own `insecure_transport` is keyed by in [`InsecureTransportMap`]: (`providers`,
/// `<p>`), the acceptance of that connection (PV-2): every dial to the provider's own destination is judged by it
/// (never another provider's of the same plane), and so is the outbound auth binding core opens for provider `<p>`
/// (`<p>-outbound`) toward its token endpoint.
pub const PROVIDERS_SECTION: &str = "providers";

/// LOOPBACK ONLY: the refusal of `providers.<name>.insecure_transport` when the provider's effective `token_url`
/// (the entry's own over its catalog's) names a host that is not loopback. The acceptance is the connection's own
/// (PV-2); where the provider also has a token endpoint, that endpoint takes the same acceptance, and plaintext
/// toward a token endpoint on any other host is never accepted, whatever the entry says (docs/configuration.md
/// "The plaintext rule"). A provider with no `token_url` is not refused here. Loopback is a loopback address
/// (127.0.0.0/8, `::1`, an IPv4-mapped loopback) or exactly `localhost`, read on the URL by the GRANT reading
/// (`busbar_contract::net::host_is_loopback`; never an IPv4-compatible address or a name under localhost); the connector judges the
/// located address again at every dial and sends a credential in clear to loopback alone (LOOPBACK-PLAINTEXT).
#[must_use]
pub fn provider_acceptance_refusal(name: &str, token_url: Option<&str>) -> Option<String> {
    let at = format!("providers.{name}.insecure_transport");
    let url = token_url?;
    // INTERFACE-MOVE row 26 (designer 2A R2a): the GRANT reading.
    let loopback = busbar_contract::net::url_host(url)
        .is_some_and(|host| busbar_contract::net::host_is_loopback(&host));
    (!loopback).then(|| {
        format!(
            "BUSBAR-3163: {at} is set, but the provider's token_url is not on a loopback host: plaintext is \
             accepted for a provider's token endpoint on loopback only (127.0.0.0/8, ::1, localhost), never \
             toward another host. Serve the token endpoint over verified TLS and remove {at}"
        )
    })
}

/// One acceptance object as written at `at`, its full key (`<path>.insecure_transport`, or a root listener's
/// `listen_insecure_transport`): the keys and the `accept` words are judged here so each refusal names its key,
/// then [`InsecureTransportDoc::resolve_at`] judges the list and the reason.
pub(crate) fn insecure_transport_at(
    at: &str,
    value: &YamlValue,
) -> Result<InsecureTransport, String> {
    let refuse = |key: &str, why: &str| format!("BUSBAR-3163: {at}{key} {why}");
    let Some(pairs) = value.as_mapping() else {
        return Err(refuse(
            "",
            "must be a map: { accept: plaintext | unverified_tls | [plaintext, unverified_tls], reason: \"...\" }",
        ));
    };
    for (key, _) in pairs {
        match key.as_str() {
            Some("accept" | "reason") => {}
            Some(other) => {
                return Err(refuse(
                    &format!(".{other}"),
                    "is not a key of an acceptance: the keys are accept and reason",
                ))
            }
            None => {
                return Err(refuse(
                    "",
                    "has a key that is not a word: the keys are accept and reason",
                ))
            }
        }
    }
    let word = |v: &YamlValue| matches!(v.as_str(), Some("plaintext" | "unverified_tls"));
    match value.get("accept") {
        None => {
            return Err(refuse(
                ".accept",
                "is missing: name plaintext, unverified_tls or both",
            ))
        }
        Some(accept) if word(accept) => {}
        Some(accept)
            if accept
                .as_sequence()
                .is_some_and(|items| items.iter().all(word)) => {}
        Some(_) => {
            return Err(refuse(
                ".accept",
                "is not plaintext, unverified_tls or a list of them",
            ))
        }
    }
    if value
        .get("reason")
        .is_some_and(|reason| !reason.is_null() && reason.as_str().is_none())
    {
        return Err(refuse(".reason", "must be one line of text"));
    }
    let doc = busbar_contract::yaml::from_value::<InsecureTransportDoc>(value.clone())
        .map_err(|e| refuse("", &format!("does not parse: {e}")))?;
    doc.resolve_at(at)
}

/// Parses every auth instance's core-owned provisioning policy. Image capabilities and
/// inbound link references are checked after the boot walk by `directory::check_provisioning`.
pub fn parse_provisioning(
    deploy: &DeployCfg,
) -> Result<BTreeMap<Box<str>, ProvisioningCfg>, Vec<String>> {
    let mut out = BTreeMap::new();
    let mut refused = Vec::new();
    for (name, def) in &deploy.identity_providers {
        let Some(value) = &def.provisioning else {
            continue;
        };
        let cfg = match busbar_contract::yaml::from_value::<ProvisioningCfg>(value.clone()) {
            Ok(cfg) => cfg,
            Err(error) => {
                refused.push(format!("identity-providers.{name}.provisioning: {error}"));
                continue;
            }
        };
        match crate::directory::check_provisioning_shape(name, &cfg) {
            Ok(()) => {
                out.insert(name.as_str().into(), cfg);
            }
            Err(mut reasons) => refused.append(&mut reasons),
        }
    }
    if refused.is_empty() {
        Ok(out)
    } else {
        Err(refused)
    }
}

/// Every registration of plane section `section` (its bag `bag`, as written) at the registration pointers
/// `pointers` (`D_UPSTREAM_PATH`, RFC 6901, last token `*`) that states `upstream_credentials: passthrough`: its
/// member path as the operator reads it (`<section>.<parent>.<member>`), in document order. A pointer that is not a
/// registration pointer, or a block with no member map there, holds none.
pub(crate) fn passthrough_registrations(
    section: &str,
    bag: &YamlValue,
    pointers: &[&str],
) -> Vec<String> {
    use busbar_contract::yaml::MappingExt as _;
    let mut found = Vec::new();
    for pointer in pointers {
        let Some(parent) = registration_parent(pointer) else {
            continue;
        };
        let Some(members) = parent
            .iter()
            .try_fold(bag, |node, token| ValueExt::get(node, token.as_str()))
            .and_then(ValueExt::as_mapping)
        else {
            continue;
        };
        for (member, entry) in members {
            let Some(member) = member.as_str() else {
                continue;
            };
            let passthrough = entry
                .as_mapping()
                .and_then(|entry| entry.get_key(busbar_contract::section::UPSTREAM_CREDENTIALS_KEY))
                .filter(|mode| !mode.is_null())
                .and_then(|mode| {
                    busbar_contract::yaml::from_value::<UpstreamCreds>(mode.clone()).ok()
                })
                .is_some_and(|mode| mode == UpstreamCreds::Passthrough);
            if passthrough {
                let mut path = section.to_owned();
                for token in parent.iter().map(String::as_str).chain([member]) {
                    path.push('.');
                    path.push_str(token);
                }
                found.push(path);
            }
        }
    }
    found
}

/// The longest a reason may be (TRANSPORT-SECURITY-POLICY §4).
pub(crate) const MAX_REASON_CHARS: usize = 256;

/// One `accept` word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum AcceptWord {
    Plaintext,
    UnverifiedTls,
}

/// `accept: <word>` or `accept: [<word>, ...]`.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum AcceptDoc {
    One(AcceptWord),
    Many(Vec<AcceptWord>),
}

/// `<kind>.<name>.insecure_transport` as written (TRANSPORT-SECURITY-POLICY §4): the grammar of the object,
/// before validation. An unknown key is refused.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InsecureTransportDoc {
    accept: AcceptDoc,
    #[serde(default)]
    reason: Option<String>,
}

/// A validated `insecure_transport`: the acceptance and the human's reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InsecureTransport {
    pub accept: busbar_plugin_sdk::host_side::caller::Accept,
    pub reason: Box<str>,
}

impl InsecureTransportDoc {
    /// Validates the object: `accept` is `plaintext`, `unverified_tls` or a non-empty list of distinct words;
    /// `reason` is present, 1..=256 printable characters, no newline and not the `<why ...>` placeholder core
    /// prints in BUSBAR-3160/3161. Every refusal is BUSBAR-3163 naming `<path>.insecure_transport.<key>`.
    pub fn resolve(self, path: &str) -> Result<InsecureTransport, String> {
        self.resolve_at(&format!("{path}.insecure_transport"))
    }

    /// [`Self::resolve`] for an acceptance written at `at`, its full key; every refusal names `<at>.<key>`.
    pub(crate) fn resolve_at(self, at: &str) -> Result<InsecureTransport, String> {
        use busbar_plugin_sdk::host_side::caller::Accept;
        let words = match self.accept {
            AcceptDoc::One(w) => vec![w],
            AcceptDoc::Many(v) => v,
        };
        if words.is_empty() {
            return Err(format!(
                "BUSBAR-3163: {at}.accept is an empty list: name plaintext, unverified_tls or both"
            ));
        }
        let mut bits = 0u8;
        for w in &words {
            let bit = match w {
                AcceptWord::Plaintext => Accept::PLAINTEXT,
                AcceptWord::UnverifiedTls => Accept::UNVERIFIED_TLS,
            };
            if bits & bit != 0 {
                return Err(format!(
                    "BUSBAR-3163: {at}.accept repeats a value: each of plaintext and unverified_tls is named once"
                ));
            }
            bits |= bit;
        }
        let reason = self.reason.unwrap_or_default();
        let bad = if reason.trim().is_empty() {
            Some("is missing or empty: say why this instance may not use verified TLS")
        } else if reason.chars().count() > MAX_REASON_CHARS {
            Some("is longer than 256 characters")
        } else if reason.chars().any(char::is_control) {
            Some("holds a newline or a control character: one printable line")
        } else if reason.trim_start().starts_with("<why") {
            Some("is the <why ...> placeholder: write the real reason")
        } else {
            None
        };
        if let Some(why) = bad {
            return Err(format!("BUSBAR-3163: {at}.reason {why}"));
        }
        Ok(InsecureTransport {
            accept: Accept(bits),
            reason: reason.into(),
        })
    }
}

impl InsecureTransport {
    /// The `accept` words as the audit row, the admin API and the warning print them.
    #[must_use]
    pub fn accept_words(&self) -> Vec<&'static str> {
        use busbar_plugin_sdk::host_side::caller::Accept;
        let mut words = Vec::new();
        if self.accept.0 & Accept::PLAINTEXT != 0 {
            words.push("plaintext");
        }
        if self.accept.0 & Accept::UNVERIFIED_TLS != 0 {
            words.push("unverified_tls");
        }
        words
    }

    /// The BUSBAR-3162 warning line, logged at every boot and every kept reload (policy §4 "Visibility").
    /// `endpoints` is the instance's declared endpoints as `dest (class, note)`; empty = none declared yet.
    #[must_use]
    pub fn warning_line(&self, path: &str, module: &str, endpoints: &[String]) -> String {
        let accept = self.accept_words();
        let accept = if accept.len() == 1 {
            accept[0].to_owned()
        } else {
            format!("[{}]", accept.join(", "))
        };
        let dests = if endpoints.is_empty() {
            "no declared endpoint uses this yet".to_owned()
        } else {
            endpoints.join(", ")
        };
        format!(
            "BUSBAR-3162: {path} (module {module}) runs with insecure_transport: accept {accept} for {dests}. Anything sent to it, credentials included, can be read and altered by anyone who can intercept the network path. Reason: \"{}\". Remove {path}.insecure_transport once the server offers verifiable TLS.",
            self.reason
        )
    }
}

/// One instance acceptance as a generation build announces it (policy §4 "Visibility"): its BUSBAR-3162 line
/// and the resource of its `config.insecure_transport_accepted` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announced {
    /// `<kind>:<instance>:accept=<words>`, as a plane seat's row is `plane:<instance>:accept=<words>`.
    pub resource: String,
    /// The BUSBAR-3162 warning line ([`InsecureTransport::warning_line`]).
    pub line: String,
}

/// The section words whose acceptances [`instance_acceptances`] announces, each with the kind word its audit
/// row names. A plane's section word is its instance name, so a plane is never one of these: its seat
/// announces it with the upstreams it dials (`plane_seats::audit_acceptance`).
const ANNOUNCED_SECTIONS: [(&str, &str); 6] = [
    ("store", "store"),
    ("secrets", "secret"),
    ("identity-providers", "identity-provider"),
    ("hooks", "hook"),
    ("export", "export"),
    (PROVIDERS_SECTION, "provider"),
];

/// Every acceptance of a store, secret, identity-provider, hook, export or provider instance in `cfg`, in key
/// order. The destinations are what the instance declares at check (its ENDPOINT records, judged there); a
/// provider's is its token endpoint, never printed as a URL.
#[must_use]
pub fn instance_acceptances(cfg: &super::RootCfg) -> Vec<Announced> {
    const DECLARED: &str = "every destination the instance declares";
    const UNKNOWN: &str = "unknown";
    cfg.min3
        .insecure_transport
        .iter()
        .filter_map(|((section, name), accepted)| {
            let (_, kind) = ANNOUNCED_SECTIONS
                .iter()
                .find(|(word, _)| *word == &**section)?;
            let name = &**name;
            let (path, module, dests) = match *kind {
                "store" => (
                    "store".to_owned(),
                    cfg.store.as_ref().map(|store| store.module.as_str()),
                    DECLARED,
                ),
                "secret" => (
                    format!("secrets.{name}"),
                    cfg.secrets.get(name).map(|secret| secret.module.as_str()),
                    DECLARED,
                ),
                "identity-provider" => (
                    format!("identity-providers.{name}"),
                    cfg.identity_providers
                        .get(name)
                        .map(|provider| provider.module.as_str()),
                    DECLARED,
                ),
                "hook" => (
                    format!("hooks.{name}"),
                    cfg.hooks.get(name).map(|hook| hook.plugin.as_str()),
                    DECLARED,
                ),
                "export" => (
                    format!("export.{name}"),
                    cfg.export_defs.get(name).map(|def| def.module.as_str()),
                    DECLARED,
                ),
                _ => (
                    format!("providers.{name}"),
                    cfg.providers
                        .get(name)
                        .and_then(|provider| provider.auth.as_ref())
                        .map(super::providers::ProviderAuth::as_str),
                    "the provider's token endpoint (token_url)",
                ),
            };
            Some(Announced {
                resource: format!("{kind}:{name}:accept={}", accepted.accept_words().join(",")),
                line: accepted.warning_line(&path, module.unwrap_or(UNKNOWN), &[dests.to_owned()]),
            })
        })
        .collect()
}

impl Announced {
    /// `<kind>:<instance>`: which instance's acceptance this is, whatever it accepts.
    #[must_use]
    pub fn instance_key(&self) -> &str {
        self.resource
            .split_once(":accept=")
            .map_or(self.resource.as_str(), |(key, _)| key)
    }
}

/// The `<kind>:<instance>` of every acceptance the last generation build of this process announced.
static IN_FORCE: std::sync::Mutex<BTreeSet<String>> = std::sync::Mutex::new(BTreeSet::new());

/// The `<kind>:<instance>` keys of `previous` (the acceptances in force at the last generation build) that
/// `now` no longer carries: each was removed by the configuration `now` was built from, in key order.
#[must_use]
pub fn removed_acceptances(previous: &BTreeSet<String>, now: &[Announced]) -> Vec<String> {
    let kept: BTreeSet<&str> = now.iter().map(Announced::instance_key).collect();
    previous
        .iter()
        .filter(|key| !kept.contains(key.as_str()))
        .cloned()
        .collect()
}

/// A generation build (every boot and every kept reload): each [`instance_acceptances`] row is logged as its
/// BUSBAR-3162 line and audited as `config.insecure_transport_accepted`, as a plane seat's acceptance is; an
/// acceptance the last build carried and this one does not is audited `config.insecure_transport_removed`
/// (resource `<kind>:<instance>`, TRANSPORT-SECURITY-POLICY §4 "Visibility").
pub fn announce_instances(cfg: &super::RootCfg) {
    let rows = instance_acceptances(cfg);
    for one in &rows {
        tracing::warn!("{}", one.line);
        crate::audit_ring::AUDIT.record_by(
            super::listener_acceptance::INSECURE_ACCEPTED,
            &one.resource,
            crate::audit_ring::OUTCOME_APPLIED,
            "system",
        );
    }
    let mut in_force = IN_FORCE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for key in removed_acceptances(&in_force, &rows) {
        tracing::info!("{key}: its insecure_transport acceptance was removed");
        crate::audit_ring::AUDIT.record_by(
            super::listener_acceptance::INSECURE_REMOVED,
            &key,
            crate::audit_ring::OUTCOME_APPLIED,
            "system",
        );
    }
    *in_force = rows
        .iter()
        .map(|one| one.instance_key().to_owned())
        .collect();
}

/// The audit action of an instance's `private_reach` in force at a generation build (H-OUTBOUND-AUTHZ §3.10).
pub const PRIVATE_REACH_GRANTED: &str = "config.private_reach_granted";

/// The audit action of a `private_reach` the last generation build carried and this one does not.
pub const PRIVATE_REACH_REMOVED: &str = "config.private_reach_removed";

/// The kind word a `private_reach` row names for a section word ([`ANNOUNCED_SECTIONS`] less providers, which
/// carry no `private_reach`).
fn reach_kind(section: &str) -> Option<&'static str> {
    ANNOUNCED_SECTIONS
        .iter()
        .find(|(word, _)| *word == section && *word != PROVIDERS_SECTION)
        .map(|(_, kind)| *kind)
}

/// Every instance `private_reach` of `cfg` as a generation build announces it, in key order: its BUSBAR-3165 line
/// and the resource of its `config.private_reach_granted` row, `<kind>:<instance>:reach=<origin>,<origin>`.
/// The origins are the operator's own words, canonical; a change to any of them changes the resource.
#[must_use]
pub fn instance_reaches(cfg: &super::RootCfg) -> Vec<Announced> {
    cfg.min3
        .private_reach
        .iter()
        .filter_map(|((section, name), origins)| {
            let kind = reach_kind(section)?;
            let path = if kind == "store" {
                "store".to_owned()
            } else {
                format!("{section}.{name}")
            };
            let list = origins
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            Some(Announced {
                resource: format!("{kind}:{name}:reach={list}"),
                line: format!(
                    "{}: {path} runs with private_reach [{}]: its dials to these origins may reach a private or \
                     loopback address (never a cloud-metadata address, an obfuscated address encoding or any \
                     other origin). Remove {path}.private_reach once the instance no longer needs private reach.",
                    crate::diagnostics::CONFIG_PRIVATE_REACH_GRANTED.banner(),
                    list.replace(',', ", "),
                ),
            })
        })
        .collect()
}

/// The `<kind>:<instance>` of every `private_reach` the last generation build of this process announced.
static REACH_IN_FORCE: std::sync::Mutex<BTreeSet<String>> = std::sync::Mutex::new(BTreeSet::new());

/// A generation build (every boot and every kept reload; H-OUTBOUND-AUTHZ §3.10 "Audit and metrics"): each
/// [`instance_reaches`] row is logged as its BUSBAR-3165 warning and audited as `config.private_reach_granted`,
/// as an acceptance is ([`announce_instances`]); a `private_reach` the last build carried and this one does not
/// is audited `config.private_reach_removed` (resource `<kind>:<instance>`). Every change to the key is a new
/// configuration, written through the admin's full scope as a registration's `allow_private` is, and so is
/// audited at its write and again here, at the build that puts it in force.
pub fn announce_private_reach(cfg: &super::RootCfg) {
    let rows = instance_reaches(cfg);
    for one in &rows {
        tracing::warn!("{}", one.line);
        crate::audit_ring::AUDIT.record_by(
            PRIVATE_REACH_GRANTED,
            &one.resource,
            crate::audit_ring::OUTCOME_APPLIED,
            "system",
        );
    }
    let mut in_force = REACH_IN_FORCE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let kept: BTreeSet<&str> = rows.iter().map(Announced::reach_key).collect();
    for key in in_force.iter().filter(|key| !kept.contains(key.as_str())) {
        tracing::info!("{key}: its private_reach was removed");
        crate::audit_ring::AUDIT.record_by(
            PRIVATE_REACH_REMOVED,
            key,
            crate::audit_ring::OUTCOME_APPLIED,
            "system",
        );
    }
    *in_force = rows.iter().map(|one| one.reach_key().to_owned()).collect();
}

/// The implicit `upstream-<n>-outbound` instances a generation opens with core keys taken off their `connection`
/// form (`<plane>.<registration>`, the keys): each `private_reach` logged as its BUSBAR-3165 warning and audited
/// `config.private_reach_granted` (resource `registration:<plane>.<registration>:reach=<origins>`), each
/// `insecure_transport` logged as its BUSBAR-3162 line and audited `config.insecure_transport_accepted`
/// (`registration:<plane>.<registration>:accept=<words>`), as an authored instance's are ([`announce_private_reach`],
/// [`announce_instances`]).
pub fn announce_implicit<'a>(instances: impl IntoIterator<Item = (String, &'a ImplicitKeys)>) {
    for (name, keys) in instances {
        let path = format!("{name}.auth.connection");
        if !keys.private_reach.is_empty() {
            let list = keys
                .private_reach
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            tracing::warn!(
                "{}: {path} runs with private_reach [{}]: its dials to these origins may reach a private or \
                 loopback address (never a cloud-metadata address, an obfuscated address encoding or any other \
                 origin). Remove the registration's `auth.connection.private_reach` once it is not needed.",
                crate::diagnostics::CONFIG_PRIVATE_REACH_GRANTED.banner(),
                list.join(", ")
            );
            crate::audit_ring::AUDIT.record_by(
                PRIVATE_REACH_GRANTED,
                &format!("registration:{name}:reach={}", list.join(",")),
                crate::audit_ring::OUTCOME_APPLIED,
                "system",
            );
        }
        if let Some(accepted) = keys.insecure_transport.as_ref() {
            tracing::warn!(
                "{}",
                accepted.warning_line(
                    &path,
                    "the registration's connection style",
                    &["every destination the instance declares".to_owned()]
                )
            );
            crate::audit_ring::AUDIT.record_by(
                super::listener_acceptance::INSECURE_ACCEPTED,
                &format!(
                    "registration:{name}:accept={}",
                    accepted.accept_words().join(",")
                ),
                crate::audit_ring::OUTCOME_APPLIED,
                "system",
            );
        }
    }
}

impl Announced {
    /// `<kind>:<instance>` of a [`instance_reaches`] row, whatever it reaches.
    #[must_use]
    pub fn reach_key(&self) -> &str {
        self.resource
            .split_once(":reach=")
            .map_or(self.resource.as_str(), |(key, _)| key)
    }
}

/// Each registration's own hook attach list, keyed `<term>/<member>`: what core hands the hook
/// attachment table (DESIGN-REVIEW M4).
pub type RegistrationHooks = BTreeMap<String, Vec<String>>;

/// Take each registration's own `hooks:` off a plane's block, at every member of the plane's
/// declared registration pointers (`D_UPSTREAM_PATH`, RFC 6901, last token `*`), as the document is
/// read and so before the plane's schema, `check` and `open` see the block. A list of bare hook
/// names is returned keyed `<term>/<member>`; any other shape, an empty name, a dotted name or a
/// name reaching onto another section (`sections`) is refused, never dropped. A member writing no
/// `hooks` attaches nothing.
pub fn lift_registration_hooks(
    term: &str,
    bag: &mut YamlValue,
    pointers: &[&str],
    sections: &[&'static str],
) -> Result<RegistrationHooks, Vec<String>> {
    use busbar_contract::section::REGISTRATION_HOOKS_KEY as HOOKS;
    use busbar_contract::yaml::MappingExt as _;
    let mut attached = RegistrationHooks::new();
    let mut refused = Vec::new();
    for pointer in pointers {
        let Some(parent) = registration_parent(pointer) else {
            refused.push(format!(
                "{term}{pointer}: a registration path is an RFC 6901 pointer ending in its only `*`"
            ));
            continue;
        };
        let Some(members) = parent
            .iter()
            .try_fold(&mut *bag, |node, token| node.get_mut(token.as_str()))
            .and_then(ValueExt::as_mapping_mut)
        else {
            continue;
        };
        for (member, entry) in members.iter_mut() {
            let Some(member) = member.as_str() else {
                continue;
            };
            let at = format!("{term}{}/{}", parent_text(&parent), escaped(member));
            let Some(written) = entry.as_mapping_mut().and_then(|e| e.remove_key(HOOKS)) else {
                continue;
            };
            let names = match written.as_sequence() {
                Some(list) => list
                    .iter()
                    .map(|name| name.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>(),
                None => None,
            };
            let Some(names) = names else {
                refused.push(format!(
                    "{at}: `{HOOKS}:` must be a list of hook names from the top-level `{HOOKS}:` map"
                ));
                continue;
            };
            let mut ok = true;
            for name in &names {
                if let Err(why) =
                    super::plane_sections::refuse_cross_plane_reference(&at, name, sections)
                {
                    refused.push(why);
                    ok = false;
                }
            }
            let key = format!("{term}/{member}");
            match attached.entry(key) {
                std::collections::btree_map::Entry::Occupied(_) => {
                    refused.push(format!("{at}: `{member}` is registered twice in `{term}`"));
                }
                std::collections::btree_map::Entry::Vacant(slot) => {
                    if ok && !names.is_empty() {
                        slot.insert(names);
                    }
                }
            }
        }
    }
    if refused.is_empty() {
        Ok(attached)
    } else {
        Err(refused)
    }
}

/// The decoded tokens above a registration pointer's final `*`, or `None` when it is not one.
fn registration_parent(pointer: &str) -> Option<Vec<String>> {
    let mut tokens = pointer
        .strip_prefix('/')?
        .split('/')
        .map(|token| {
            let mut decoded = String::new();
            let mut chars = token.chars();
            while let Some(c) = chars.next() {
                decoded.push(if c == '~' {
                    match chars.next()? {
                        '0' => '~',
                        '1' => '/',
                        _ => return None,
                    }
                } else {
                    c
                });
            }
            Some(decoded)
        })
        .collect::<Option<Vec<_>>>()?;
    (tokens.pop()? == "*" && !tokens.iter().any(|t| t == "*")).then_some(tokens)
}

fn escaped(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

fn parent_text(tokens: &[String]) -> String {
    tokens.iter().map(|t| format!("/{}", escaped(t))).collect()
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/min3_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/registration_hooks_lifted.rs"]
mod registration_hooks_lifted;
