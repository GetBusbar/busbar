// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Safe readback of one resolved configuration generation. This is deliberately a projection,
//! never serialization of `RootCfg`, raw plane documents, or resolved secret material.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{json, Map, Value};

use super::{PluginsCfg, RootCfg};

/// Owned values are copied only after their disclosure policy has been established. A view says
/// what a generation was configured with, not which sockets, runtime or Store are physically active.
#[derive(Clone, Debug, Serialize)]
pub struct ConfiguredView {
    /// Private comparison digests only; never expose policy material or a reusable source document.
    #[serde(skip)]
    pub(crate) security_digest: super::security_policy::SecurityDigest,
    #[serde(skip)]
    pub(crate) deployment_security_digest: [u8; 32],
    pub meaning: &'static str,
    pub sections: BTreeMap<String, Value>,
    /// Boot-only source facts that resolution does not retain. Absence here must not be read as
    /// an absent/default setting in the operator's document.
    pub unavailable_from_resolved: Vec<&'static str>,
    /// The generation's `log:` as written, for the publication applier
    /// ([`crate::observability::apply_configured_log`]); its view is the `log` section.
    #[serde(skip)]
    configured_log: Option<String>,
    /// The generation's connection library (PV-12): every `providers:` entry, deployed or shipped.
    #[serde(skip)]
    library: super::library_view::LibraryView,
}

impl ConfiguredView {
    /// The `log:` filter this generation was configured with, unparsed.
    #[must_use]
    pub fn configured_log(&self) -> Option<&str> {
        self.configured_log.as_deref()
    }

    /// The generation's connection library: the deployed entries, and once its documents are
    /// captured, the shipped catalog entries the operator does not state.
    #[must_use]
    pub fn library(&self) -> &super::library_view::LibraryView {
        &self.library
    }

    /// Joins this build's admitted planes and its registrations' references onto the generation's
    /// library ([`super::library_view::LibraryView::join`]). Every build calls it once its planes'
    /// registrations are declared: the boot and each apply, so an apply's view carries its own.
    pub fn join_library(app: &mut crate::state::App, join: &super::library_view::LibraryJoin) {
        let Some(view) = app.configured_view.as_mut() else {
            return;
        };
        std::sync::Arc::make_mut(view).library.join(join);
    }

    /// Capture source-only public facts while the composition transaction still owns its parsed
    /// documents. Opaque filenames and catalog URL/options remain presence/name projections.
    pub fn capture_documents(
        app: &mut crate::state::App,
        deploy: &super::DeployCfg,
        catalog: &std::collections::HashMap<String, super::ProviderDef>,
    ) {
        super::restart::capture_documents(app, deploy);
        app.document_source_fingerprints = deploy.document_source_fingerprints;
        let Some(view) = app.configured_view.as_mut() else {
            return;
        };
        let view = std::sync::Arc::make_mut(view);
        view.deployment_security_digest = super::security_policy::digest(&json!({
            "admin_require_mtls": deploy.admin_require_mtls,
        }));
        view.sections.insert(
            "config".into(),
            json!({
                "locked": deploy.config.locked,
            }),
        );
        view.sections.insert(
            "providers_file".into(),
            json!({
                "configured": deploy.providers_file.is_some(),
                "process_override": app.providers_override.is_some(),
            }),
        );
        view.sections.insert(
            "provider_catalog".into(),
            json!({
                "names": catalog.keys().collect::<std::collections::BTreeSet<_>>(),
                "values": "hidden",
                "public": catalog.iter().map(|(name, def)| (name, catalog_provider_view(def))).collect::<BTreeMap<_, _>>(),
            }),
        );
        view.sections.insert(
            "admin_require_mtls".into(),
            json!(deploy.admin_require_mtls),
        );
        // ADMIN-API-1.6 §3.5: the switches only. `K_user` is derived from the keyset at boot and
        // is never configuration, so no surface can serve it.
        view.sections.insert(
            "records".into(),
            json!({
                "user": deploy.records.user.as_str(),
                "labels": deploy.records.labels,
            }),
        );
        view.sections
            .insert("shutdown".into(), json!(deploy.shutdown));
        view.library.add_shipped(catalog);
        // Provider protocol options are carried opaquely after resolution. Read only the
        // host's typed authored override here; the catalog's typed protocol is shown separately.
        if let Some(Value::Object(providers)) = view.sections.get_mut("providers") {
            for (name, provider) in providers {
                provider["protocol_override"] =
                    json!(deploy.providers.get(name).and_then(|p| p.protocol.as_ref()));
            }
        }
        view.unavailable_from_resolved.clear();
    }

    #[must_use]
    pub fn from_root(cfg: &RootCfg, plugins: &PluginsCfg) -> Self {
        let sources = generation_sources(&cfg.grammar);
        let sources = &sources;
        let mut sections = BTreeMap::new();
        macro_rules! put {
            ($key:literal, $value:expr) => {
                sections.insert($key.into(), json!($value));
            };
        }
        put!("listen", cfg.listen);
        // The public origin is validated at boot; nevertheless do not project URL text here:
        // URLs and other opaque strings can contain credentials even outside userinfo.
        put!("public_url", presence(cfg.public_url.is_some()));
        // A log filter is not a secret: the value as written, the one in force, and whether the
        // process's `--log` overrides it.
        put!("log", crate::observability::log_view(cfg.log.as_deref()));
        put!("admin_listen", cfg.admin_listen);
        put!("tls", tls_view(cfg.tls.as_ref()));
        put!("admin_tls", tls_view(cfg.admin_tls.as_ref()));
        put!("rate_card", cfg.rate_card);
        put!("groups", cfg.groups);
        put!(
            "security",
            json!({
                "blocked_metadata_hosts": cfg.blocked_metadata_hosts,
                "allow_metadata_hosts": cfg.allow_metadata_hosts,
                "allow_all_metadata": cfg.allow_all_metadata,
            })
        );

        let l = &cfg.limits;
        macro_rules! fields {
            ($($field:ident),+ $(,)?) => {
                {
                    let mut fields = Map::new();
                    $(fields.insert(stringify!($field).into(), json!(l.$field));)+
                    Value::Object(fields)
                }
            };
        }
        put!(
            "limits",
            fields!(
                upstream_request_timeout_secs,
                request_body_max_bytes,
                idle_conns_per_host,
                idle_conn_timeout_secs,
                max_inbound_concurrent,
                max_keys_per_principal,
                max_auto_provisioned_groups,
                hard_down_cooldown_secs,
                upstream_error_body_max_bytes,
                tls_handshake_timeout_secs,
                request_body_read_timeout_secs,
                max_honored_retry_after_secs,
            )
        );
        put!(
            "advanced",
            json!({
                "usage_flush_interval_ms": l.usage_flush_interval_ms,
                "wait_for_commit": l.wait_for_commit,
            })
        );
        put!(
            "outbound",
            json!({
                "http1_only": l.upstream_http1_only,
                "h2_prior_knowledge": l.upstream_h2_prior_knowledge,
                "block_private_addresses": cfg.guard.block_private_addresses,
            })
        );
        put!(
            "health",
            fields!(default_probe_interval_secs, default_probe_timeout_secs)
        );
        put!("routing", fields!(default_policy_timeout_ms));
        put!("export_limits", fields!(key_gauge_limit));

        put!(
            "store",
            cfg.store
                .as_ref()
                .map(|s| plugin_view(&s.module, &s.settings, sources))
        );
        let secrets: BTreeMap<_, _> = cfg
            .secrets
            .iter()
            .map(|(name, def)| (name, plugin_view(&def.module, &def.settings, sources)))
            .collect();
        put!("secrets", secrets);
        put!(
            "identity-providers",
            identities_view(&cfg.identity_providers, sources)
        );
        put!(
            "auth",
            json!({
                "present": cfg.auth.is_some(),
                "chain": cfg.auth.as_ref().map(|a| a.chain.iter().map(|e| &e.name).collect::<Vec<_>>()),
                "admin_auth": cfg.admin_auth,
                "role_bindings": cfg.auth.as_ref().map(|auth| role_bindings_view(&auth.role_bindings)),
                "other_fields": "hidden",
            })
        );
        put!("issuer", presence(cfg.issuer.is_some()));

        put!("export", exporters_view(&cfg.export_defs, sources));
        put!("hooks", hooks_view(&cfg.hooks, sources));
        put!("global_hooks", cfg.global_hooks);
        put!("hook_attachments", plane_attachments_view(&cfg.plane_defs));

        // No provider URL, credential reference or plane-owned value is serialized. The names of
        // opaque provider options explain coverage without retaining any of their values.
        let providers: BTreeMap<_, _> = cfg
            .providers
            .iter()
            .map(|(name, p)| {
                (
                    name,
                    json!({
                        "base_url": presence(!p.base_url.is_empty()),
                        "api_key": presence(!p.api_key.is_none()),
                        "token_url": presence(p.token_url.is_some()),
                        "path": presence(p.path.is_some()),
                        "path_base": presence(p.path_base.is_some()),
                        "health": presence(p.health.is_some()),
                        "health_config": health_view(p.health.as_ref()),
                        "auth_style": p.auth.as_ref().map(super::ProviderAuth::as_str),
                        "allow_metadata_hosts": p.allow_metadata_hosts,
                        "scope": presence(p.scope.is_some()),
                        "subject": presence(p.subject.is_some()),
                        "opaque_keys": p.table.keys().collect::<Vec<_>>(),
                    }),
                )
            })
            .collect();
        put!("providers", providers);
        put!(
            "plane_sections",
            cfg.plane_sections
                .iter()
                .map(|name| (*name, presence(true)))
                .collect::<BTreeMap<_, _>>()
        );
        // Each provider plane's routing as its catalog resolved it, under the plane's section key
        // (ROOT-TERM-CUT: core reads no member or member-set map of its own): its members' typed core
        // keys and its groups' typed routing. Never the block as written: a plane-owned value or a
        // credential reference is not core's to serialize.
        for (key, view) in catalog_views(cfg) {
            sections.insert(key, view);
        }
        put!(
            "plugins",
            json!({
                "enabled": plugins.enabled, "dir": plugins.dir,
                "min_versions": plugins.min_versions,
                "trust": {
                    "allow_untrusted": plugins.trust.allow_untrusted,
                    "publishers": plugins.trust.publishers.iter().map(|p| json!({
                        "name": p.name, "plugins": p.plugins, "keys": p.keys.iter().map(|key| json!({"public_key_sha256": hex::decode(&key.public_key).ok().map(|bytes| hex::encode(crate::hashing::Sha256::digest(&bytes))), "revoked": key.revoked})).collect::<Vec<_>>(),
                    })).collect::<Vec<_>>(),
                },
                "fetch": {"count": plugins.fetch.len(), "values": "hidden"},
                "breakers": plugin_breakers_view(&cfg.plugin_breakers),
            })
        );
        Self {
            security_digest: super::security_policy::root_digest(cfg, plugins),
            deployment_security_digest: [0; 32],
            meaning: "generation_configured_not_physical_activation",
            sections,
            unavailable_from_resolved: vec![
                "config",
                "providers_file",
                "admin_require_mtls",
                "shutdown.deregister_delay",
            ],
            configured_log: cfg.log.clone(),
            library: super::library_view::LibraryView::of_deployed(
                &cfg.providers,
                |name| cfg.identity_providers.contains_key(name),
                &cfg.min3.insecure_transport,
            ),
        }
    }

    /// Refresh definitions changed by clone-and-swap mutations without rebuilding `RootCfg`.
    /// The caller must use the same captured `App` generation for this refresh and its version.
    /// Root configuration values remain the build-time projection, never a fresh disk/Store read.
    pub fn refresh_mutable_registries(&mut self, app: &crate::state::App) {
        let sources = generation_sources(&app.grammar);
        let sources = &sources;
        self.sections
            .insert("groups".into(), json!(app.groups_registry));
        self.sections
            .insert("hooks".into(), hooks_view(&app.hook_registry, sources));
        self.sections
            .insert("global_hooks".into(), json!(app.global_hooks));
        self.sections.insert(
            "identity-providers".into(),
            identities_view(&app.identity_providers, sources),
        );
        self.sections
            .insert("export".into(), exporters_view(&app.export_defs, sources));
        // PUT admin-auth is a live App clone/swap, not a RootCfg rebuild. Only this known safe
        // member is refreshed; data-auth configuration remains the captured build-time view.
        if let Some(Value::Object(auth)) = self.sections.get_mut("auth") {
            auth.insert("admin_auth".into(), json!(app.admin_chain));
        }
        // The filter in force is process state, read now: a rejected reload keeps the prior one.
        self.sections.insert(
            "log".into(),
            json!(crate::observability::log_view(
                self.configured_log.as_deref()
            )),
        );
    }
}

/// THE CONFIG DIGEST of `app`'s generation (`GET /info` and `GET /config` `config_digest`): lowercase
/// hex SHA-256 of the canonical JSON of its [`ConfiguredView`] with the live registries refreshed,
/// the same projection the settings readback serves. Canonical because every object is key-sorted
/// and every member's order is fixed by the projection. The view carries a secret only as its
/// reference or presence, so the digest moves when a section changes and never with a secret
/// value. `None` when the generation captured no view.
#[must_use]
pub fn config_digest(app: &crate::state::App) -> Option<String> {
    let mut view = ConfiguredView::clone(app.configured_view.as_deref()?);
    view.refresh_mutable_registries(app);
    let canonical = serde_json::to_vec(&view).ok()?;
    Some(hex::encode(crate::hashing::Sha256::digest(&canonical)))
}

/// PLUGIN-FAULT-POLICY N3 (designer 2, point 5): `plugins.breakers` as resolved. `instances`: each
/// written block, by instance name, with its kind, the block as written (`null` where it omits a
/// key) and the cell configuration it resolved to over its kind's default; `kind_defaults`: what
/// an instance no block names runs, per kind. Numbers only: a breaker block holds no secret.
fn plugin_breakers_view(breakers: &super::PluginBreakers) -> Value {
    fn cell(cfg: &busbar_kernel_breaker::cfg::BreakerCfg) -> Value {
        json!({
            "base_cooldown_secs": cfg.base_cooldown_secs,
            "max_cooldown_secs": cfg.max_cooldown_secs,
            "consecutive_n": cfg.trip.consecutive_n,
        })
    }
    let instances: Map<String, Value> = breakers
        .resolved()
        .map(|(kind, instance, block, resolved)| {
            (
                instance.to_owned(),
                json!({
                    "kind": kind.to_string(),
                    "written": {
                        "base_cooldown_secs": block.base_cooldown_secs,
                        "max_cooldown_secs": block.max_cooldown_secs,
                        "consecutive_n": block.trip.as_ref().and_then(|trip| trip.consecutive_n),
                    },
                    "resolved": cell(resolved),
                }),
            )
        })
        .collect();
    let kind_defaults: Map<String, Value> = busbar_contract::plugin::Kind::ALL
        .into_iter()
        .map(|kind| {
            (
                kind.to_string(),
                cell(&busbar_kernel_breaker::cfg::plugin_cell_cfg(kind)),
            )
        })
        .collect();
    json!({"instances": instances, "kind_defaults": kind_defaults})
}

// Each projection names its fields explicitly. New config members remain hidden until reviewed.
fn health_view(health: Option<&super::HealthCfg>) -> Value {
    health.map(|h| json!({"mode": h.mode, "interval_secs": h.interval_secs, "timeout_secs": h.timeout_secs})).unwrap_or(Value::Null)
}

fn catalog_provider_view(def: &super::ProviderDef) -> Value {
    json!({
        "protocol": def.protocol,
        "auth_style": def.auth.as_ref().map(super::ProviderAuth::as_str),
        "health_config": health_view(def.health.as_ref()),
        "allow_metadata_hosts": def.allow_metadata_hosts,
        "base_url": presence(!def.base_url.is_empty()), "path": presence(def.path.is_some()),
        "path_base": presence(def.path_base.is_some()), "token_url": presence(def.token_url.is_some()),
        "scope": presence(def.scope.is_some()), "subject": presence(def.subject.is_some()),
        "error_map_keys": def.error_map.keys().collect::<std::collections::BTreeSet<_>>(),
        "opaque_keys": def.options.keys().collect::<std::collections::BTreeSet<_>>(),
    })
}

fn role_bindings_view(bindings: &super::RoleBindings) -> Value {
    json!(bindings
        .iter()
        .map(|(provider, roles)| {
            (
                provider,
                roles
                    .iter()
                    .map(|(role, binding)| {
                        let (verbs, verbs_state) = match binding.verb_grant() {
                            Some(Ok(super::VerbGrant::All)) => (json!("*"), "present"),
                            Some(Ok(super::VerbGrant::Named(names))) => (json!(names), "present"),
                            // A malformed value has no safe policy projection. Never copy arbitrary JSON here.
                            Some(Err(_)) => (Value::Null, "unavailable"),
                            None => (Value::Null, "absent"),
                        };
                        let mut view = json!({"group": binding.group,
            "admin_scope": binding.admin_scope, "verbs": verbs, "verbs_state": verbs_state});
                        // Every loaded plane's grant field, `null` where the binding states none.
                        for field in crate::plane_grants::grant::grant_fields() {
                            view[field.as_str()] = Value::Null;
                        }
                        for (field, names) in &binding.plane_grants {
                            view[field] = json!(names);
                        }
                        (role, view)
                    })
                    .collect::<BTreeMap<_, _>>(),
            )
        })
        .collect::<BTreeMap<_, _>>())
}

fn identities_view(
    defs: &super::IdentityProviders,
    sources: &busbar_contract::secret_ref::Sugars,
) -> Value {
    let views: BTreeMap<_, _> = defs
        .iter()
        .map(|(name, def)| {
            let mut view = plugin_view(&def.module, &def.settings, sources);
            view["max_admin_scope"] = json!(def.max_admin_scope);
            view["token"] = presence(def.token.is_some());
            view["browser_login"] = presence(def.browser_login.is_some());
            (name, view)
        })
        .collect();
    json!(views)
}

fn exporters_view(
    defs: &super::ExportDefs,
    sources: &busbar_contract::secret_ref::Sugars,
) -> Value {
    let views: BTreeMap<_, _> = defs
        .iter()
        .map(|(name, def)| {
            let mut view = plugin_view(&def.module, &def.settings, sources);
            view["streams"] = json!(def.streams);
            view["fields"] = json!(def.fields);
            view["durable"] = json!(def.durable);
            (name, view)
        })
        .collect();
    json!(views)
}

fn hooks_view(
    defs: &std::collections::HashMap<String, super::HookCfg>,
    sources: &busbar_contract::secret_ref::Sugars,
) -> Value {
    let views: BTreeMap<_, _> = defs
        .iter()
        .map(|(name, def)| {
            let mut view = plugin_view(&def.plugin, &def.settings, sources);
            view["kind"] = json!(def.kind);
            view["timeout_ms"] = json!(def.timeout_ms);
            view["priority"] = json!(def.priority);
            view["on_error"] = json!(def.on_error());
            view["prompt"] = json!(def.prompt);
            view["user"] = json!(def.user);
            (name, view)
        })
        .collect();
    json!(views)
}

fn presence(present: bool) -> Value {
    json!({"present": present, "value": "hidden"})
}

fn tls_view(tls: Option<&super::TlsCfg>) -> Value {
    match tls {
        None => presence(false),
        Some(tls) => json!({
            "present": true, "cert": presence(true), "key": presence(true),
            "client_ca": presence(tls.client_ca.is_some()),
            "client_auth": tls.client_auth,
        }),
    }
}

/// The shorthand a generation was read under: what its readback treats as a reference (§3.17). A
/// generation decoded without a grammar (a fixture; every read binds one) admits no word: only
/// canonical references are references, never what the live axis holds now.
fn generation_sources(
    grammar: &super::grammar::GrammarField,
) -> busbar_contract::secret_ref::Sugars {
    grammar
        .get()
        .map(|grammar| grammar.sugars.clone())
        .unwrap_or_default()
}

fn plugin_view(
    module: &str,
    settings: &busbar_contract::plugin_settings::Settings,
    sources: &busbar_contract::secret_ref::Sugars,
) -> Value {
    plugin_view_with(
        module,
        settings,
        &super::settings_public::public(module),
        sources,
    )
}

/// `sources` is the shorthand admitted owners declared: a declared shorthand is a reference and
/// is never copied into the public view.
fn plugin_view_with(
    module: &str,
    settings: &busbar_contract::plugin_settings::Settings,
    public: &std::collections::BTreeSet<String>,
    sources: &busbar_contract::secret_ref::Sugars,
) -> Value {
    json!({
        "module": module,
        "settings_keys": settings.key_names(),
        "settings_public": settings.snapshot_view(&crate::seal::acquire(), public, sources),
    })
}

/// Every plane section's hook attach lists, by config section: the section's own `hooks:` list and
/// one list per configured instance. An instance with no hooks is present with an empty list, so a
/// reader can tell "configured, nothing attached" from "not configured".
fn plane_attachments_view(
    defs: &BTreeMap<&'static str, Box<dyn super::plane_sections::PlaneCfg>>,
) -> Value {
    let sections: BTreeMap<&str, Value> = defs
        .iter()
        .map(|(section, def)| {
            let gates = def.container_gates();
            let entries: BTreeMap<String, Vec<String>> = gates.containers.into_iter().collect();
            (
                *section,
                json!({"section": gates.section_hooks, "entries": entries}),
            )
        })
        .collect();
    json!(sections)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/readback_tests.rs"]
mod tests;

/// One member set's typed routing, its members named under the declaring plane's member word
/// `words.member`, each with its capacities and the plane's own keys as written (tags hidden).
fn member_set_view(
    set: &super::member_sets::MemberSetCfg,
    words: busbar_contract::member_set::MemberSetWords,
) -> Value {
    use super::{AffinityMode, OnExhaustedCfg};
    let members: Vec<_> = set
        .members
        .iter()
        .map(|m| {
            let mut view = Map::new();
            view.insert(words.member.to_owned(), json!(m.name));
            view.insert("weight".to_owned(), json!(m.weight));
            for (want, capacity) in &m.capacity {
                view.insert(want.to_string(), json!(capacity));
            }
            view.insert("tier".to_owned(), json!(m.tier));
            view.insert("attempt_timeout_ms".to_owned(), json!(m.attempt_timeout_ms));
            for (key, value) in &m.attrs {
                view.insert(key.clone(), json!(value));
            }
            view.insert(
                "tags".to_owned(),
                json!({"count": m.tags.len(), "values": "hidden"}),
            );
            Value::Object(view)
        })
        .collect();
    let breaker = set.breaker.as_ref().map(|b| json!({
        "base_cooldown_secs": b.base_cooldown_secs, "max_cooldown_secs": b.max_cooldown_secs,
        "trip": b.trip.as_ref().map(|t| json!({"mode": t.mode, "window_secs": t.window_secs,
            "threshold": t.threshold, "min_requests": t.min_requests, "consecutive_n": t.consecutive_n})),
    }));
    let exhausted = set.on_exhausted.as_ref().map(|mode| match mode {
        OnExhaustedCfg::Reject => json!("reject"),
        OnExhaustedCfg::LeastBad => json!("least_bad"),
        // The fallback key is `fallback_<member set word>` of the declaring plane.
        OnExhaustedCfg::FallbackMemberSet(name) => {
            let mut fallback = Map::new();
            fallback.insert(
                format!("fallback_{}", words.set.replace(' ', "_")),
                json!(name),
            );
            Value::Object(fallback)
        }
        OnExhaustedCfg::Queue { max_ms } => json!({"queue": {"max_ms": max_ms}}),
    });
    json!({
        "members": members, "weights": set.weights, "tier": set.tier,
        "attempt_timeout_ms": set.attempt_timeout_ms, "repeatable": set.repeatable,
        "upstream_credentials": set.upstream_credentials, "breaker": breaker,
        "failover": set.failover.as_ref().map(|f| json!({"timeout_secs": f.timeout_secs,"max_hops": f.max_hops,"exclusions": f.exclusions})),
        "on_exhausted": exhausted,
        "affinity": set.affinity.as_ref().map(|a| json!({"mode": match a.mode { AffinityMode::Session => "session" }, "header_name": a.header_name})),
        // The authored list as written (order and spelling), for hook-order edits; the resolved
        // fields after it describe what was read from it.
        "hooks": set.hooks,
        "ordering_strategy": set.policy.native_name().unwrap_or("weighted"),
        "ordering_explicit": set.base_named, "gates": set.gates,
    })
}

/// Each provider plane's catalog view, keyed by the plane's section key: its members under the
/// key path of its declared member map, each with its provider and core-owned member keys, and
/// each named group's typed routing ([`member_set_view`]).
fn catalog_views(cfg: &RootCfg) -> Vec<(String, Value)> {
    use busbar_contract::section::REGISTRATION_HOOKS_KEY;
    use busbar_contract::yaml::ValueExt;

    use crate::plane_driver::provider_catalog::RouteKind;
    let Some(catalogs) = cfg.grammar.provider_catalogs() else {
        return Vec::new();
    };
    let planes = cfg
        .grammar
        .prepared()
        .map_or(&[][..], |read| read.provider_planes());
    let mut views = Vec::new();
    for plan in catalogs.values() {
        let key = cfg.grammar.get().map_or(plan.instance.as_str(), |grammar| {
            grammar.section_key_of(&plan.instance)
        });
        // The member map's key in the block: the plane's declared member path (its `/<members>/*` pointer).
        let members_key = planes
            .iter()
            .find(|plane| plane.instance == plan.instance)
            .and_then(|plane| plane.member_paths.first())
            .and_then(|pointer| pointer.strip_suffix("/*"))
            .map(|parent| parent.trim_start_matches('/').replace('/', "."))
            .filter(|parent| !parent.is_empty())
            .unwrap_or_else(|| plan.words().members.to_owned());
        // The member key the plane's own schema marks as the far-end name, under which each
        // member's wire name is shown.
        let member_schema = planes
            .iter()
            .find(|plane| plane.instance == plan.instance)
            .map(|plane| {
                super::member_sets::SchemaKeys::of(
                    plane.settings_schema.as_deref(),
                    plane.member_paths.iter().map(String::as_str),
                )
            })
            .unwrap_or_default();
        let wire_key = member_schema.with_role(super::member_sets::UPSTREAM_NAME_ROLE);
        let members: BTreeMap<&str, Value> = plan
            .targets()
            .values()
            .map(|m| {
                let mut member = Map::new();
                member.insert("provider".to_owned(), json!(m.provider));
                if let Some(wire_key) = wire_key {
                    member.insert(wire_key.to_owned(), json!(m.wire_name));
                }
                member.insert("max_requests".to_owned(), json!(m.max_requests));
                member.insert("max_concurrent".to_owned(), json!(m.max_concurrent));
                (m.member.as_str(), Value::Object(member))
            })
            .collect();
        let mut view = Map::new();
        view.insert(members_key, json!(members));
        // Section hooks are core-owned names, validated by resolve and retained beside the
        // plane's bag for native hook binding. The catalog holds only members and groups, so
        // rebuilding its view from the catalog alone loses this attachment. Project only the
        // names, never the raw section or any of its plane-owned values.
        if let Some(hooks) = cfg
            .endpoint_resources
            .get(plan.instance.as_str())
            .and_then(|resource| {
                resource.downcast_ref::<(&'static str, busbar_contract::yaml::Value)>()
            })
            .and_then(|(_, section)| section.get(REGISTRATION_HOOKS_KEY))
            .and_then(|listed| listed.as_sequence())
        {
            let names: Vec<&str> = hooks.iter().filter_map(|hook| hook.as_str()).collect();
            view.insert(REGISTRATION_HOOKS_KEY.to_owned(), json!(names));
        }
        for set in plan.member_sets().values() {
            if let RouteKind::NamedMemberSet(name) = &set.kind {
                view.insert(name.clone(), member_set_view(&set.config, plan.words()));
            }
        }
        views.push((key.to_owned(), Value::Object(view)));
    }
    views
}
