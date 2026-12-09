// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Pure ownership split for an admitted plane's declared registration maps.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use busbar_contract::json::{JsonValueTrait, Map, Value};
use busbar_contract::secure::{Overflow, SecureJson, SecureJsonView as View};

use super::{ConfiguredUpstreams, UpstreamDef, Upstreams};
use crate::auth_bindings::{bind_upstreams_for, ImplicitInstance, OperatorAuth, UpstreamView};
use crate::config::min3::{parse_upstream_entry, UpstreamAuthForm, UpstreamCfg};
use crate::plugin_config::TrustAnchor;

/// The core-owned keys of a registration: the library reference (ARCH-PLAN D2a) and the connection fields.
const CORE_KEYS: &[&str] = &[
    crate::config::providers::LIBRARY_REFERENCE_KEY,
    "url",
    // The library grammar's second spelling of `url`: core's in a registration too (resolve_connection reads it
    // as `url`, and refuses it beside `provider:` as a restated connection), never a plane's key.
    "base_url",
    "command",
    "tls",
    "auth",
    "upstream_credentials",
    "allow_private",
    "resource",
    "max_watch_lines",
    "max_resource_holds",
    INSECURE_TRANSPORT_KEY,
];
const MAX_PATHS: usize = 4;

/// The connection's own acceptance (PV-2, DESIGN-REFINE PROVIDERS question 5): a core key of a library entry and of
/// an inline registration, never in a plane's bag, judged by the one acceptance grammar (BUSBAR-3163).
const INSECURE_TRANSPORT_KEY: &str = "insecure_transport";

/// The connection's own `insecure_transport`, as the operator's document states it at `own_at` (`providers.<name>`
/// for a library entry, the registration's path for an inline one). A library entry's acceptance is consent: one the
/// providers catalog states for `provider` is refused, never carried. Ok(None) = the connection states none.
fn own_acceptance(
    library: &crate::config::providers::Library<'_>,
    provider: Option<&str>,
    own_at: &str,
    stated: Option<&Value>,
) -> Result<Option<crate::config::min3::InsecureTransport>, String> {
    if let Some(name) = provider {
        if library
            .shipped
            .get(&name)
            .is_some_and(|entry| entry.get(INSECURE_TRANSPORT_KEY).is_some())
        {
            return Err(format!(
                "BUSBAR-3163: `providers.{name}.insecure_transport` is stated by the providers catalog: an \
                 acceptance is the operator's consent, written under `providers.{name}` in config.yaml; a \
                 catalog entry never grants it"
            ));
        }
    }
    let Some(stated) = stated.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let at = format!("{own_at}.{INSECURE_TRANSPORT_KEY}");
    let written = busbar_contract::yaml::to_value(stated)
        .map_err(|_| format!("BUSBAR-3163: {at} is not an acceptance map"))?;
    crate::config::min3::insecure_transport_at(&at, &written).map(Some)
}

/// A plane-visible bag and its separately owned core definitions. The authored input is never mutated. Every
/// tree of the operator's text (the visible bag, the retained core fields, the legacy block) is a [`SecureJson`]:
/// wiped when it drops.
pub struct Declared {
    pub visible_bag: SecureJson,
    pub definitions: ConfiguredUpstreams,
    /// Names sorted by registration, derived while resolving this plane's outbound styles.
    pub token_exchange_upstreams: Vec<Box<str>>,
    pub origins: BTreeMap<Box<str>, String>,
    pub parsed: BTreeMap<Box<str>, UpstreamCfg>,
    /// Each registration naming a `providers:` entry (`provider: <name>`): (its path, the entry's name).
    pub references: Vec<(String, String)>,
    /// Each retained registration's core fields (path -> an object of them).
    retained: BTreeMap<String, SecureJson>,
    /// The operator's block as written, less every retained registration's core fields: the only source a
    /// plane's migrate may move a registration's connection values from (DESIGN-REFINE §17).
    legacy: SecureJson,
    /// The library entry's plane keys added to each registration's visible copy (path -> keys): the plane reads
    /// them, but the document keeps the reference, so they are taken out again on reattach.
    lent: BTreeMap<String, Vec<String>>,
    pointers: Vec<String>,
    instance: String,
}

/// An implicit outbound auth instance to open, scoped to one declared registration.
/// Credentials remain source references, never resolved values in plane-visible config.
pub struct DeclaredAuth {
    pub upstream: Box<str>,
    pub spec: ImplicitInstance,
    pub credential: Option<busbar_contract::secret_ref::SecretRef>,
    /// H-OUTBOUND-AUTHZ §3.10: the implicit instance's own `private_reach` and `insecure_transport`, taken off its
    /// `connection` form by core; empty for every other form.
    pub implicit: crate::config::min3::ImplicitKeys,
}

impl Declared {
    /// H-OUTBOUND-AUTHZ §3.10: each registration whose `connection` form carries its implicit instance's core keys
    /// (`private_reach`, `insecure_transport`), as `<plane instance>.<registration>` and the keys.
    pub fn implicit_keys(
        &self,
    ) -> impl Iterator<Item = (String, &crate::config::min3::ImplicitKeys)> + '_ {
        self.parsed.iter().filter_map(move |(name, cfg)| {
            let keys = &cfg.auth.as_ref()?.implicit;
            (!keys.private_reach.is_empty() || keys.insecure_transport.is_some())
                .then(|| (format!("{}.{name}", self.instance), keys))
        })
    }

    /// Resolve binding owners and mode flags against admitted descriptions before this generation opens.
    pub fn resolve_bindings(
        &mut self,
        styles: &[(&str, Vec<&str>)],
        operator: &[OperatorAuth<'_>],
        flags: &dyn Fn(&str, &str) -> u64,
    ) -> Result<Vec<DeclaredAuth>, Vec<String>> {
        // Each registration's definition, held here: the table answers an owned `Arc`, and a view borrows its url.
        let defs: Vec<_> = self
            .parsed
            .keys()
            .map(|name| self.definitions.get(name))
            .collect();
        let views: Vec<_> = self
            .parsed
            .iter()
            .zip(&defs)
            .map(|((name, cfg), def)| UpstreamView {
                name,
                auth: cfg.auth.as_ref(),
                upstream_credentials: cfg.upstream_credentials,
                stdio: def.as_ref().is_some_and(|d| d.command.is_some()),
                url: def.as_ref().and_then(|d| d.url.as_deref()),
            })
            .collect();
        let bindings = bind_upstreams_for(&self.instance, &views, styles, operator, flags)?;
        let mut definitions = ConfiguredUpstreams::default();
        let mut implicit = Vec::new();
        let mut exchanges = Vec::new();
        for binding in bindings {
            let Some((current, protocol)) = self.definitions.registration(&binding.name) else {
                return Err(vec![
                    "an outbound binding has no declared registration".into()
                ]);
            };
            let mut definition = (*current).clone();
            definition.auth = binding.auth;
            if binding.scoped_token_exchange {
                exchanges.push(binding.name.clone());
            }
            if let Some(spec) = binding.implicit {
                let credential = self
                    .parsed
                    .get(&binding.name)
                    .and_then(|cfg| cfg.auth.as_ref())
                    .and_then(|auth| match &auth.form {
                        UpstreamAuthForm::Bearer(value) => Some(value.clone()),
                        UpstreamAuthForm::ApiKey { secret, .. } => Some(secret.clone()),
                        UpstreamAuthForm::TokenExchange { subject_token, .. } => {
                            Some(subject_token.clone())
                        }
                        UpstreamAuthForm::Connection { credential, .. } => credential.clone(),
                        _ => None,
                    });
                implicit.push(DeclaredAuth {
                    upstream: binding.name.clone(),
                    spec,
                    credential,
                    implicit: self
                        .parsed
                        .get(&binding.name)
                        .and_then(|cfg| cfg.auth.as_ref())
                        .map(|auth| auth.implicit.clone())
                        .unwrap_or_default(),
                });
            }
            definitions.insert(binding.name, Arc::new(definition), protocol.map(Box::from));
        }
        self.token_exchange_upstreams = exchanges;
        for (name, limits) in self.definitions.watch_limits() {
            definitions.set_watch(name, limits);
        }
        self.definitions = definitions;
        Ok(implicit)
    }

    /// Every secret reference the declared registrations state, by config position: each form's credential
    /// (`bearer`, `api_key.secret`, `token_exchange.subject_token`, `connection.credential`), each stdio
    /// `command.env` value and each `tls.client_identity`. The same parse boot opens them from, so `--validate` judges what boot resolves.
    pub fn secret_refs(&self) -> Vec<(String, busbar_contract::secret_ref::SecretRef)> {
        let mut refs = Vec::new();
        for (name, cfg) in &self.parsed {
            let at = format!("{}.{name}", self.instance);
            if let Some(auth) = cfg.auth.as_ref() {
                match &auth.form {
                    UpstreamAuthForm::Bearer(value) => {
                        refs.push((format!("{at}.auth.bearer"), value.clone()))
                    }
                    UpstreamAuthForm::ApiKey { secret, .. } => {
                        refs.push((format!("{at}.auth.api_key.secret"), secret.clone()));
                    }
                    UpstreamAuthForm::TokenExchange { subject_token, .. } => {
                        refs.push((
                            format!("{at}.auth.token_exchange.subject_token"),
                            subject_token.clone(),
                        ));
                    }
                    UpstreamAuthForm::Connection {
                        credential: Some(credential),
                        ..
                    } => {
                        refs.push((
                            format!("{at}.auth.connection.credential"),
                            credential.clone(),
                        ));
                    }
                    UpstreamAuthForm::Instance(_) | UpstreamAuthForm::Connection { .. } => {}
                }
            }
            if let Some(def) = self.definitions.get(name) {
                if let Some(command) = def.command.as_ref() {
                    for (key, value) in &command.env {
                        refs.push((format!("{at}.command.env.{key}"), value.clone()));
                    }
                }
                if let Some(identity) = def.tls.client_identity.as_ref() {
                    refs.push((format!("{at}.tls.client_identity"), identity.clone()));
                }
            }
        }
        refs
    }

    /// Only this instance's caller-mode registrations, after resolve_bindings.
    pub fn caller_upstreams(&self) -> Vec<Box<str>> {
        self.definitions
            .names()
            .filter(|name| {
                self.definitions
                    .get(name)
                    .is_some_and(|d| d.auth.as_ref().is_some_and(|a| a.caller))
            })
            .map(Box::from)
            .collect()
    }

    /// Reattach core fields after a plane normalizes its visible bag. A plane may not change core policy.
    ///
    /// A registration core retained gets its core fields back and may state none itself. A registration at a
    /// declared path that core retained nothing for is one the plane's migrate moved there from the operator's
    /// older shape (DESIGN-REFINE §17): its core fields are accepted only when every value is one the operator's
    /// own block holds for that registration ([`moved_from_legacy`]: a plane may move a `url`, `tls`, `command` or
    /// `auth`, it may not mint one), and the result is then judged exactly as an authored document.
    pub fn reattach(&self, normalized_visible: &SecureJson) -> Result<SecureJson, Vec<String>> {
        let pointers: Vec<_> = self.pointers.iter().map(String::as_str).collect();
        let members = registrations(normalized_visible.view(), &pointers)?;
        let mut refused = Vec::new();
        let mut moved = false;
        for (name, path, value) in members {
            let retained = self.retained.contains_key(&path);
            for key in CORE_KEYS {
                let Some(stated) = value.get(key) else {
                    continue;
                };
                if retained {
                    refused.push(format!(
                        "{path}/{key}: a plane cannot return a core-owned field"
                    ));
                } else if moved_from_legacy(self.legacy.view(), name, key, stated) {
                    moved = true;
                } else {
                    refused.push(format!(
                        "{path}/{key}: a plane may move a registration's connection value the operator wrote \
                         for `{name}`; it may not mint one"
                    ));
                }
            }
        }
        let mut result = normalized_visible.clone();
        for (path, core) in &self.retained {
            decode(path).map_err(|e| vec![e])?;
            let Some(mut member) = result
                .pointer_mut(path)
                .filter(|member| member.view().is_object())
            else {
                refused.push(format!(
                    "{path}: a plane cannot remove or rename a registration's retained core fields"
                ));
                continue;
            };
            for key in self.lent.get(path).into_iter().flatten() {
                member.remove(key);
            }
            for (key, value) in core.view().members() {
                member.insert(key.expose(), value).map_err(overflow)?;
            }
        }
        if !refused.is_empty() {
            return Err(refused);
        }
        if moved {
            // The moved registration is judged exactly as an authored one (guard, scheme, `allow_private`,
            // its binding's form), by the reader core uses for a written document.
            declared(
                &self.instance,
                &result,
                &pointers,
                &crate::plugin_config::upstream_anchor,
            )?;
        }
        Ok(result)
    }
}

/// Value provenance of one core field `key` a plane's migrate moved into registration `name` (DESIGN-REFINE §17).
/// The sources are the operator's own entries for `name`: every object `legacy` holds under a member named `name`,
/// at any depth (the older shape is the plane's, so core does not know where it sat). A text value may be moved to
/// another position (a plane restructures `command`, `tls` or `auth`); any other scalar keeps its member name
/// (`allow_private: true` must come from an `allow_private: true`, never from another flag). `upstream_credentials`
/// is a core policy word an older block also wrote once for every registration, so a member of that name anywhere
/// in the block holding the same value is a source too. Nothing a registration's own entry does not hold is
/// accepted: a plane never mints a destination, a credential or a policy, nor crosses one between registrations.
fn moved_from_legacy(legacy: View<'_>, name: &str, key: &str, stated: View<'_>) -> bool {
    let mut sources = Vec::new();
    entries_named(legacy, name, &mut sources);
    if key == "upstream_credentials" && member_holds(legacy, key, stated) {
        return true;
    }
    leaves_held(stated, key, &sources)
}

/// Every object held under a member named `name` in `value`, at any depth.
fn entries_named<'v>(value: View<'v>, name: &str, out: &mut Vec<View<'v>>) {
    for (member, child) in value.members() {
        if member == name && child.is_object() {
            out.push(child);
        }
        entries_named(child, name, out);
    }
    for item in value.items() {
        entries_named(item, name, out);
    }
}

/// Whether some member named `key` in `value`, at any depth, holds exactly `stated`.
fn member_holds(value: View<'_>, key: &str, stated: View<'_>) -> bool {
    if value.is_object() {
        value.members().any(|(member, child)| {
            (member == key && child.same(stated)) || member_holds(child, key, stated)
        })
    } else if value.is_array() {
        value.items().any(|item| member_holds(item, key, stated))
    } else {
        false
    }
}

/// Whether every scalar under `value` (named by `key`, its nearest member name) is held by one of `sources`.
fn leaves_held(value: View<'_>, key: &str, sources: &[View<'_>]) -> bool {
    if value.is_object() {
        value
            .members()
            .all(|(member, child)| leaves_held(child, member.expose(), sources))
    } else if value.is_array() {
        value.items().all(|item| leaves_held(item, key, sources))
    } else if value.is_string() {
        sources.iter().any(|source| holds_text(*source, value))
    } else {
        sources
            .iter()
            .any(|source| holds_scalar(*source, key, value))
    }
}

/// Whether `text` is a text scalar somewhere under `value`.
fn holds_text(value: View<'_>, text: View<'_>) -> bool {
    if value.is_object() {
        value.members().any(|(_, child)| holds_text(child, text))
    } else if value.is_array() {
        value.items().any(|item| holds_text(item, text))
    } else {
        value.same(text)
    }
}

/// Whether `scalar` sits under a member named `key` (directly, or as an element of its list) in `value`.
fn holds_scalar(value: View<'_>, key: &str, scalar: View<'_>) -> bool {
    if value.is_object() {
        value.members().any(|(member, child)| {
            (member == key && scalar_in(child, scalar)) || holds_scalar(child, key, scalar)
        })
    } else if value.is_array() {
        value.items().any(|item| holds_scalar(item, key, scalar))
    } else {
        false
    }
}

/// Whether `value` is `scalar`, or a list holding it.
fn scalar_in(value: View<'_>, scalar: View<'_>) -> bool {
    value.same(scalar) || (value.is_array() && value.items().any(|item| item.same(scalar)))
}

/// A tree that could not grow (allocation refused): the split refuses, naming no value.
fn overflow(_: Overflow) -> Vec<String> {
    vec!["a declared registration does not fit in memory".into()]
}

/// A core subset of a registration (its connection fields), as the sonic tree the connection grammar reads
/// (`providers::resolve_connection` and the upstream entry grammar take one). Only core fields: never the plane's
/// bag.
fn connection_tree(core: &SecureJson) -> Result<Value, Vec<String>> {
    let bytes = core.to_secure_vec().map_err(overflow)?;
    busbar_contract::json::parse_value(&bytes)
        .map_err(|_| vec!["a declared registration's connection fields are not JSON".into()])
}

/// Split this instance's admitted registration objects from the plane's opaque settings, outside any read: no
/// shorthand grammar, so each registration's secret references are canonical ([`declared_with_library`] reads under
/// the grammar of the read the block belongs to).
pub fn declared(
    instance: &str,
    authored: &SecureJson,
    pointers: &[&str],
    anchor: &dyn Fn(&str) -> Result<Arc<TrustAnchor>, String>,
) -> Result<Declared, Vec<String>> {
    let empty = Map::new();
    let library = crate::config::providers::Library {
        shipped: &empty,
        deployed: &empty,
    };
    declared_with_library(
        instance,
        authored,
        pointers,
        &library,
        None,
        &busbar_contract::secret_ref::Sugars::default(),
        anchor,
    )
}

/// [`declared`] over the `providers:` connection library (ARCH-PLAN D2, D2a): a registration writing
/// `provider: <name>` takes its connection from the entry the operator's `providers:` states, inline core fields are
/// an unnamed entry, and both go through the one resolver (`crate::config::providers::resolve_connection`). With a
/// `referrer` (this plane among the admitted ones) the entry belongs to the plane declaring its `protocol`, a
/// reference may not restate it, and the entry's plane-owned keys are judged by the owning plane's
/// D_PROVIDER_SCHEMA and lent to the registration's visible copy where it does not write them itself.
/// D_REGISTRATION_DEFAULT_PROTOCOL also lends the resolved protocol to the plane before check and open.
/// Each registration's `auth:` secret reference is read under `sugars`, the grammar of the read the block belongs to.
pub fn declared_with_library(
    instance: &str,
    authored: &SecureJson,
    pointers: &[&str],
    library: &crate::config::providers::Library<'_>,
    referrer: Option<&crate::config::providers::Referrer<'_>>,
    sugars: &busbar_contract::secret_ref::Sugars,
    anchor: &dyn Fn(&str) -> Result<Arc<TrustAnchor>, String>,
) -> Result<Declared, Vec<String>> {
    let members = registrations(authored.view(), pointers)?;
    let mut visible_bag = authored.clone();
    let mut legacy = authored.clone();
    let mut definitions = ConfiguredUpstreams::default();
    let mut origins = BTreeMap::new();
    let mut parsed = BTreeMap::new();
    let mut retained = BTreeMap::new();
    let mut lent = BTreeMap::new();
    let mut references = Vec::new();
    let mut refused = Vec::new();
    // Existing settings schemas receive a protocol only when the operator wrote one inline.
    let lend_protocol = referrer.is_some_and(|plane| plane.registration_default.is_some());
    for (name, path, value) in members {
        let at = format!("{instance}{path}");
        let mut core = SecureJson::object();
        for key in CORE_KEYS {
            if let Some(value) = value.get(key) {
                core.root_mut().insert(key, value).map_err(overflow)?;
            }
        }
        // With the admitted planes known, the registration's `protocol` is the connection's too: judged against
        // who owns the entry, and refused on a reference. It stays in the plane's copy, the plane's own word.
        let read_limit = |key: &str| -> Result<Option<usize>, String> {
            value
                .get(key)
                .map(|value| {
                    value
                        .as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or_else(|| {
                            format!("{at}.{key}: expected a nonnegative platform-sized integer")
                        })
                })
                .transpose()
        };
        let watch_limits = match (
            read_limit("max_watch_lines"),
            read_limit("max_resource_holds"),
            read_limit("max_concurrent"),
        ) {
            (Ok(lists), Ok(resources), Ok(concurrent)) => crate::channels::watch::Limits {
                lists: lists.unwrap_or_else(|| concurrent.map_or(8, |cap| cap.min(8))),
                resources: resources.unwrap_or(32),
            },
            (lists, resources, concurrent) => {
                refused.extend(
                    [lists, resources, concurrent]
                        .into_iter()
                        .filter_map(Result::err),
                );
                continue;
            }
        };
        let mut written = core.clone();
        written.root_mut().remove("max_watch_lines");
        written.root_mut().remove("max_resource_holds");
        if referrer.is_some() {
            let protocol = crate::config::providers::LIBRARY_PROTOCOL_KEY;
            if let Some(value) = value.get(protocol) {
                written
                    .root_mut()
                    .insert(protocol, value)
                    .map_err(overflow)?;
            }
        }
        // The connection grammar reads a sonic tree: the core fields only, never the plane's bag.
        let written = connection_tree(&written)?;
        let connection = match crate::config::providers::resolve_connection(
            library,
            &at,
            &written,
            referrer,
            &[],
        ) {
            Ok(connection) => connection,
            Err(mut errors) => {
                refused.append(&mut errors);
                continue;
            }
        };
        if connection.credential.is_some() {
            // Fail closed: a registration's credential is bound by `auth:` (an instance or a core form); the
            // entry's own `api_key` is presented only on the provider binding path today.
            refused.push(format!(
                "{at}: its `providers:` entry carries `api_key`, which a registration's connection does not \
                 present; a static operator credential is bound by `providers.<name>.auth: <instance>` naming an \
                 `identity-providers:` bearer instance that holds the secret, a per-caller credential by \
                 `upstream_credentials` or token exchange (docs/token-exchange.md)"
            ));
            continue;
        }
        // The acceptance is the connection's own, judged by the acceptance grammar and carried on the definition;
        // the upstream entry grammar never sees it.
        let mut connection_core = connection.core;
        let own_at = connection
            .provider
            .as_ref()
            .map_or_else(|| at.clone(), |name| format!("providers.{name}"));
        let acceptance = match own_acceptance(
            library,
            connection.provider.as_deref(),
            &own_at,
            connection_core.remove(&INSECURE_TRANSPORT_KEY).as_ref(),
        ) {
            Ok(acceptance) => acceptance,
            Err(why) => {
                refused.push(why);
                continue;
            }
        };
        let protocol = connection.protocol;
        let entry = Value::from(connection_core);
        let cfg = match parse_upstream_entry(&at, &entry, sugars) {
            Ok(cfg) => cfg,
            Err(mut errors) => {
                refused.append(&mut errors);
                continue;
            }
        };
        match UpstreamDef::from_config_at(name, &at, &entry, &cfg, sugars, anchor) {
            Ok(mut def) => {
                def.insecure_transport = acceptance;
                if let (Some(auth), Some(config)) = (def.auth.as_mut(), cfg.auth.as_ref()) {
                    if !matches!(config.form, UpstreamAuthForm::Instance(_)) {
                        auth.instance = implicit_identity(instance, name);
                    }
                }
                let target_protocol = if lend_protocol || connection.provider.is_some() {
                    protocol.as_deref().map(Box::from)
                } else {
                    None
                };
                definitions.insert(Box::from(name), Arc::new(def), target_protocol);
                definitions.set_watch(Box::from(name), watch_limits);
                parsed.insert(Box::from(name), cfg);
                origins.insert(Box::from(name), path.clone());
                if let Some(provider) = connection.provider {
                    references.push((at, provider));
                }
            }
            Err(mut errors) => {
                refused.append(&mut errors);
                continue;
            }
        }
        decode(&path).map_err(|e| vec![e])?;
        if let Some(mut member) = legacy
            .pointer_mut(&path)
            .filter(|member| member.view().is_object())
        {
            for key in CORE_KEYS {
                member.remove(key);
            }
        }
        if let Some(mut member) = visible_bag
            .pointer_mut(&path)
            .filter(|member| member.view().is_object())
        {
            for key in CORE_KEYS {
                member.remove(key);
            }
            let mut keys = Vec::new();
            if let Some(lent_protocol) = protocol.filter(|_| lend_protocol) {
                let key = crate::config::providers::LIBRARY_PROTOCOL_KEY;
                if let Some(authored) = member.view().get(key) {
                    core.root_mut().insert(key, authored).map_err(overflow)?;
                } else {
                    keys.push(key.to_owned());
                }
                member
                    .insert_value(key, &Value::from(lent_protocol.as_str()))
                    .map_err(overflow)?;
            } else if referrer.is_some() {
                // A plane that declares no D_REGISTRATION_DEFAULT_PROTOCOL takes no `protocol` key: an inline
                // registration's authored word was core's to judge above, so core keeps it for the write-back
                // and the plane's copy never carries it.
                let key = crate::config::providers::LIBRARY_PROTOCOL_KEY;
                if let Some(authored) = member.view().get(key) {
                    core.root_mut().insert(key, authored).map_err(overflow)?;
                }
                member.remove(key);
            }
            for (key, value) in connection.plane.iter() {
                if member.view().get(key).is_none() {
                    member.insert_value(key, value).map_err(overflow)?;
                    keys.push(key.to_owned());
                }
            }
            if !keys.is_empty() {
                lent.insert(path.clone(), keys);
            }
        }
        retained.insert(path, core);
    }
    if !refused.is_empty() {
        return Err(refused);
    }
    Ok(Declared {
        token_exchange_upstreams: Vec::new(),
        visible_bag,
        definitions,
        origins,
        parsed,
        references,
        retained,
        legacy,
        lent,
        pointers: pointers.iter().map(|p| (*p).to_owned()).collect(),
        instance: instance.to_owned(),
    })
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/moved_registration.rs"]
mod moved_registration;

/// Reserved, unambiguous host identity; operator names cannot contain the NUL namespace marker.
pub(crate) fn implicit_identity(instance: &str, name: &str) -> Box<str> {
    format!(
        "\0upstream:{}:{instance}{}:{name}",
        instance.len(),
        name.len()
    )
    .into_boxed_str()
}

fn escaped(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

fn decode(pointer: &str) -> Result<Vec<String>, String> {
    let Some(body) = pointer.strip_prefix('/') else {
        return Err("upstream path must be an absolute JSON pointer".into());
    };
    body.split('/')
        .map(|token| {
            let mut decoded = String::new();
            let mut chars = token.chars();
            while let Some(c) = chars.next() {
                if c != '~' {
                    decoded.push(c);
                    continue;
                }
                match chars.next() {
                    Some('0') => decoded.push('~'),
                    Some('1') => decoded.push('/'),
                    _ => return Err("upstream path contains an invalid JSON pointer escape".into()),
                }
            }
            Ok(decoded)
        })
        .collect()
}

fn node<'a>(mut value: View<'a>, tokens: &[String]) -> Result<Option<View<'a>>, String> {
    for token in tokens {
        if !value.is_object() {
            return Err("a declared registration parent must be an object".into());
        }
        let Some(child) = value.get(token) else {
            return Ok(None);
        };
        value = child;
    }
    Ok(Some(value))
}

fn registrations<'a>(
    authored: View<'a>,
    pointers: &[&str],
) -> Result<Vec<(&'a str, String, View<'a>)>, Vec<String>> {
    if pointers.len() > MAX_PATHS {
        return Err(vec![
            "at most four upstream registration paths are allowed".into()
        ]);
    }
    let mut parents: Vec<Vec<String>> = Vec::new();
    let mut names = BTreeSet::new();
    let mut members = Vec::new();
    for pointer in pointers {
        let mut tokens = decode(pointer).map_err(|e| vec![e])?;
        if tokens.pop().as_deref() != Some("*") || tokens.iter().any(|p| p == "*") {
            return Err(vec![
                "an upstream path must end with its only wildcard".into()
            ]);
        }
        if parents
            .iter()
            .any(|p| tokens.starts_with(p) || p.starts_with(&tokens))
        {
            return Err(vec!["upstream registration declarations overlap".into()]);
        }
        parents.push(tokens.clone());
        let Some(parent) = node(authored, &tokens).map_err(|e| vec![format!("{pointer}: {e}")])?
        else {
            continue;
        };
        if !parent.is_object() {
            return Err(vec![format!(
                "{pointer}: a registration map must be an object"
            )]);
        }
        for (name, value) in parent.members() {
            // A registration name is a derived fact (an upstream's name), checked before it is kept.
            let name = name.expose();
            if name.is_empty()
                || name.len() > super::MAX_NAME
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
            {
                return Err(vec![format!("{pointer}: a registration name must use 1..={} lowercase letters, digits, _, . or -", super::MAX_NAME)]);
            }
            if !names.insert(name) {
                return Err(vec![format!(
                    "registration '{name}' is declared more than once in this instance"
                )]);
            }
            if !value.is_object() {
                return Err(vec![format!(
                    "{pointer}: registration '{name}' must be an object"
                )]);
            }
            let mut path = String::new();
            for token in &tokens {
                path.push('/');
                path.push_str(&escaped(token));
            }
            path.push('/');
            path.push_str(&escaped(name));
            members.push((name, path, value));
        }
    }
    Ok(members)
}

/// Reserved core field prefixes for each admitted registration, including absent fields.
/// Migration must exclude plugin-declared secret matches equal to a prefix or below it
/// (prefix followed by `/`), then authorize only the exact leaves from [`core_secret_paths`].
/// Returned paths use canonical RFC6901 escaping; no credential values are returned.
pub fn core_field_paths(
    authored: &SecureJson,
    pointers: &[&str],
) -> Result<BTreeSet<String>, Vec<String>> {
    let mut paths = BTreeSet::new();
    for (_, path, _) in registrations(authored.view(), pointers)? {
        for key in CORE_KEYS {
            paths.insert(format!("{path}/{key}"));
        }
    }
    Ok(paths)
}

/// Exact core-owned secret positions admitted for migration LIFT, before literals become references.
/// This only authorizes positions; it does not move, resolve or expose any credential value.
pub fn core_secret_paths(
    authored: &SecureJson,
    pointers: &[&str],
) -> Result<BTreeSet<String>, Vec<String>> {
    let mut paths = BTreeSet::new();
    for (_, path, value) in registrations(authored.view(), pointers)? {
        if let Some(command) = value.get("command").filter(|v| !v.is_null()) {
            if !command.is_object() {
                return Err(vec![format!("{path}/command must be an object")]);
            }
            if let Some(env) = command.get("env").filter(|v| !v.is_null()) {
                if !env.is_object() {
                    return Err(vec![format!("{path}/command/env must be an object")]);
                }
                for (key, _) in env.members() {
                    paths.insert(format!("{path}/command/env/{}", escaped(key.expose())));
                }
            }
        }
        if let Some(tls) = value.get("tls").filter(|v| !v.is_null()) {
            if !tls.is_object() {
                return Err(vec![format!("{path}/tls must be an object")]);
            }
            if tls.get("client_identity").is_some() {
                paths.insert(format!("{path}/tls/client_identity"));
            }
        }
        let Some(auth) = value.get("auth").filter(|v| !v.is_null()) else {
            continue;
        };
        if auth.is_string() {
            continue;
        }
        if !auth.is_object() {
            return Err(vec![format!(
                "{path}/auth must be an instance name or an auth form"
            )]);
        }
        let mut forms = 0;
        for (form, value) in auth.members() {
            let form = form.expose();
            let suffix = match form {
                "cache_max_s" => continue,
                "bearer" => Some(""),
                "api_key" => Some("secret"),
                "token_exchange" => Some("subject_token"),
                "connection" => Some("credential"),
                _ => return Err(vec![format!("{path}/auth has an unknown auth form")]),
            };
            forms += 1;
            if form == "bearer" {
                paths.insert(format!("{path}/auth/bearer"));
            } else {
                if !value.is_object() {
                    return Err(vec![format!("{path}/auth/{form} must be an object")]);
                }
                if let Some(key) = suffix {
                    if value.get(key).is_some() {
                        paths.insert(format!("{path}/auth/{form}/{key}"));
                    }
                }
            }
        }
        if forms != 1 {
            return Err(vec![format!("{path}/auth must name exactly one form")]);
        }
    }
    Ok(paths)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod max_paths_tests {
    use super::*;
    use busbar_contract::json::json;

    /// Five registration maps, one registration each; a registration name is unique within the
    /// instance, so each map names its own.
    fn authored() -> SecureJson {
        SecureJson::from_value(&json!({
            "a": {"a-up": {"url": "https://a.test"}},
            "b": {"b-up": {"url": "https://b.test"}},
            "c": {"c-up": {"url": "https://c.test"}},
            "d": {"d-up": {"url": "https://d.test"}},
            "e": {"e-up": {"url": "https://e.test"}},
        }))
        .expect("in custody")
    }

    #[test]
    fn four_registration_paths_are_admitted_and_a_fifth_is_refused_by_max_paths() {
        assert_eq!(MAX_PATHS, 4);
        let all = ["/a/*", "/b/*", "/c/*", "/d/*", "/e/*"];
        let at = &all[..MAX_PATHS];
        let over = &all[..MAX_PATHS + 1];
        // At the cap: every distinct, non-overlapping path is read; each holds one valid registration.
        let paths = core_field_paths(&authored(), at).expect("four paths are admitted");
        assert_eq!(paths.len(), MAX_PATHS * CORE_KEYS.len());
        // The fifth path is as valid as the first four; only the count refuses it.
        assert!(core_field_paths(&authored(), &all[1..]).is_ok());
        assert_eq!(
            core_field_paths(&authored(), over).unwrap_err(),
            vec!["at most four upstream registration paths are allowed".to_string()]
        );
    }
}
