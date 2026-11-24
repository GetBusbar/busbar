// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Discovery, the kind-generic surface (ADMIN-API-1.6 §5; owner direction CD-4, Console DISC).
//!
//! ```text
//! GET /kinds                                      what exists
//! GET /kinds/{kind}/instances                     what is running
//! GET /kinds/{kind}/instances/{id}                describe
//! GET /kinds/{kind}/instances/{id}/views/{view}   generic data
//! ```
//!
//! THE API SPEAKS KINDS (ARC-1, CON-6). `category` is the engine kind (the seven plugin kinds, plus
//! `core` for core's own subsystems); `kind` is the id a client routes on: a plane's registry key,
//! otherwise the category itself. Instances are read off the configuration each kind is configured
//! under ([`Kind::root`]) and off the plane registry, never off a plugin name: the plugin an
//! instance runs appears only as data, in its `plugin` member.
//!
//! Every `config` passes through the secret rule (§14.2). The `/kinds` ETag is the discovery
//! revision: a digest over every (category, kind, instance, image, config digest), kept once per
//! generation.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use busbar_contract::json::{JsonContainerTrait, JsonValueTrait, Map, Value};
use busbar_contract::plugin::Kind;
use busbar_kernel::plane_driver::registry::PlaneDecl;
use busbar_kernel::state::{App, AppHandle};
use busbar_kernel::trust::TrustReadout;
use busbar_plugin_abi::types::KindCode;

use super::views::{self, Descriptor};
use super::{err_json, err_json_cond};
use crate::admin_state::AppAdmin as _;
use crate::v1::contract::taxonomy::Cond;
use crate::v1::contract::{AdminError, LIST_LIMIT_DEFAULT};

/// The closed category list (§5.2): the seven engine kinds and `core`.
pub(crate) const CATEGORIES: [&str; 8] = [
    KindCode::Plane.word(),
    KindCode::Auth.word(),
    KindCode::Store.word(),
    KindCode::Secret.word(),
    KindCode::Export.word(),
    KindCode::Hook.word(),
    KindCode::Transport.word(),
    "core",
];

/// What each core instance's `config` holds: the effective sections of its subsystem (§5.7).
const CORE_SECTIONS: [(&str, &[&str]); 9] = [
    (
        "process",
        &[
            "process",
            "listen",
            "public_url",
            "admin_listen",
            "tls",
            "admin_tls",
            "admin_require_mtls",
            "advanced",
            "security",
            "config",
            "providers_file",
            "plugins",
        ],
    ),
    (
        "routing",
        &[
            "providers",
            "provider_catalog",
            "routing",
            "health",
            "plane_sections",
        ],
    ),
    ("units", &["global_hooks", "records"]),
    ("limits", &["groups", "limits", "export_limits"]),
    ("ledger", &["rate_card"]),
    ("credentials", &["auth", "credentials", "issuer"]),
    ("durability", &[]),
    ("connector", &[]),
    ("trust", &[]),
];

/// The query parameters each read takes; any other is refused.
const LIST_PARAMS: &[&str] = &["category", "cursor", "limit"];
const PAGE_PARAMS: &[&str] = &["cursor", "limit"];
const VIEW_PARAMS: &[&str] = &["from_ms", "to_ms", "step_s", "filter", "cursor", "limit"];

/// One instance, as discovery reads it.
pub(crate) struct Instance {
    pub(crate) category: &'static str,
    pub(crate) kind: String,
    pub(crate) id: String,
    /// The module the operator configured it with: data, read for `plugin{}` and the image only.
    pub(super) module: Option<String>,
    /// Its configuration under the secret rule.
    pub(crate) config: Value,
    plane: Option<&'static PlaneDecl>,
}

/// The category word of a plugin kind.
fn category_of(kind: Kind) -> &'static str {
    match kind {
        Kind::Plane => KindCode::Plane,
        Kind::Transport => KindCode::Transport,
        Kind::Auth => KindCode::Auth,
        Kind::Store => KindCode::Store,
        Kind::Secret => KindCode::Secret,
        Kind::Hook => KindCode::Hook,
        Kind::Export => KindCode::Export,
    }
    .word()
}

/// A plane's kind id: its registry key, folded to `[a-z][a-z0-9_]{0,31}`.
pub(crate) fn plane_kind(key: &str) -> String {
    let mut id: String = key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    if !id.starts_with(|c: char| c.is_ascii_lowercase()) {
        id.insert(0, 'p');
        id.truncate(32);
    }
    id
}

/// The build's linked MIN-3 images of one kind (its kind word).
fn linked_images(
    category: &str,
) -> impl Iterator<Item = &'static busbar_kernel::preflight::LinkedImage> + '_ {
    busbar_kernel::preflight::root_rows()
        .linked_images
        .iter()
        .filter(move |image| image.kind == category)
}

/// The identity of the linked image of `category` that `module` names (its identity or its alias).
fn linked_identity(category: &str, module: &str) -> Option<String> {
    linked_images(category)
        .find(|image| image.identity == module || image.alias == module)
        .map(|image| image.identity.clone())
}

fn module_of(config: &Value) -> Option<String> {
    config
        .get("module")
        .and_then(|m| m.as_str())
        .map(str::to_owned)
}

/// Every instance of the running generation, in (category, kind, id) order.
pub(crate) fn inventory(app: &App) -> Vec<Instance> {
    let sections = super::config_tree::under_rule(app, |rule| {
        super::config_tree::projected_sections(app, rule)
    });
    let mut out = Vec::new();
    for kind in Kind::ALL {
        let category = category_of(kind);
        match kind {
            Kind::Plane => {
                for decl in busbar_kernel::plane_driver::registry::plane_decls() {
                    if !app.plane_configured(decl) {
                        continue;
                    }
                    out.push(Instance {
                        category,
                        kind: plane_kind(decl.key),
                        id: decl.key.to_owned(),
                        module: None,
                        config: plane_config(&sections, decl),
                        plane: Some(decl),
                    });
                }
            }
            Kind::Store => {
                if let Some(store) = sections.get(&"store").filter(|s| s.is_object()) {
                    out.push(Instance {
                        category,
                        kind: category.to_owned(),
                        id: category.to_owned(),
                        module: module_of(store),
                        config: store.clone(),
                        plane: None,
                    });
                }
            }
            Kind::Transport => {
                // A transport has no operator section: every admitted MIN-3 transport image is one
                // opened instance named by its identity (the root's transport walk). The linked
                // images are admitted at process start, so each is running.
                for image in linked_images(category) {
                    out.push(Instance {
                        category,
                        kind: category.to_owned(),
                        id: image.identity.clone(),
                        module: Some(image.identity.clone()),
                        config: Value::from(Map::new()),
                        plane: None,
                    });
                }
            }
            _ => {
                let Some(named) = sections.get(&kind.root()).and_then(|s| s.as_object()) else {
                    continue;
                };
                for (id, config) in named.iter() {
                    out.push(Instance {
                        category,
                        kind: category.to_owned(),
                        id: id.to_owned(),
                        module: module_of(config),
                        config: config.clone(),
                        plane: None,
                    });
                }
            }
        }
    }
    for (id, held) in CORE_SECTIONS {
        let mut config = Map::new();
        for section in held {
            if let Some(value) = sections.get(section) {
                config.insert(section, value.clone());
            }
        }
        out.push(Instance {
            category: "core",
            kind: "core".to_owned(),
            id: id.to_owned(),
            module: None,
            config: Value::from(config),
            plane: None,
        });
    }
    // Ordered by (kind, id) through an ordered container: no sort on the request path.
    out.into_iter()
        .map(|i| ((i.kind.clone(), i.id.clone()), i))
        .collect::<std::collections::BTreeMap<_, _>>()
        .into_values()
        .collect()
}

/// A plane's configuration: its declaring section and the sections it owns, as the generation
/// reads them back.
fn plane_config(sections: &Map, decl: &PlaneDecl) -> Value {
    let mut config = Map::new();
    for section in std::iter::once(&decl.config_section).chain(decl.owned_config_sections) {
        let value = sections.get(section).cloned().or_else(|| {
            sections
                .get(&"plane_sections")
                .and_then(|p| p.get(*section))
                .cloned()
        });
        if let Some(value) = value {
            config.insert(*section, value);
        }
    }
    Value::from(config)
}

/// Each configured plane's own configuration keyed by its instance id, as `GET /config` carries
/// it: the same `config` the plane's instance serves here, under the same secret rule, opaque to
/// core (RULES D.1: a plane's block is handed over whole; core has no section of a plane's own).
pub(crate) fn plane_configs(
    app: &App,
) -> Result<std::collections::BTreeMap<String, Value>, AdminError> {
    let sections = super::config_tree::under_rule(app, |rule| {
        super::config_tree::projected_sections(app, rule)
    });
    busbar_kernel::plane_driver::registry::plane_decls()
        .iter()
        .copied()
        .filter(|decl| app.plane_configured(decl))
        .map(|decl| {
            let bytes = busbar_contract::json::to_vec(&plane_config(&sections, decl))
                .map_err(|_| AdminError::Internal)?;
            // Read back as `GET /config` has always read it: the last of duplicate keys kept, each
            // number as its lexeme, then spelled as that read spells it.
            let mut config =
                busbar_contract::json::parse_value(&bytes).map_err(|_| AdminError::Internal)?;
            config_numbers(&mut config)?;
            Ok((decl.key.to_owned(), config))
        })
        .collect()
}

/// Spell every number of a plane's `config` in `GET /config` as that read has always spelled it:
/// an integer `-0` as `0`, and an exponent with a lower-case `e` and an explicit sign (`1E5` is
/// `1e+5`). Every other lexeme is kept byte for byte.
fn config_numbers(value: &mut Value) -> Result<(), AdminError> {
    use busbar_contract::json::JsonValueMutTrait;
    if let Some(items) = value.as_array_mut() {
        return items.iter_mut().try_for_each(config_numbers);
    }
    if let Some(members) = value.as_object_mut() {
        return members
            .iter_mut()
            .try_for_each(|(_, member)| config_numbers(member));
    }
    let Some(spelled) = busbar_contract::json::number_text(value).and_then(|t| config_number(&t))
    else {
        return Ok(());
    };
    *value =
        busbar_contract::json::parse_value(spelled.as_bytes()).map_err(|_| AdminError::Internal)?;
    Ok(())
}

/// The `GET /config` spelling of one number lexeme, `None` when it is the lexeme itself.
fn config_number(lexeme: &str) -> Option<String> {
    if lexeme == "-0" {
        return Some("0".to_owned());
    }
    let at = lexeme.find(['e', 'E'])?;
    let (mantissa, exponent) = (&lexeme[..at], &lexeme[at + 1..]);
    let signed = exponent.starts_with(['+', '-']);
    if signed && lexeme.as_bytes()[at] == b'e' {
        return None;
    }
    let sign = if signed { "" } else { "+" };
    Some(format!("{mantissa}e{sign}{exponent}"))
}

fn sha(bytes: &[u8]) -> String {
    busbar_contract::redacted::sha256_hex(bytes)
}

fn digest_of(value: &Value) -> String {
    sha(&busbar_contract::json::to_vec(value).unwrap_or_default())
}

/// The image an instance runs, by the SHA-256 of its admitted archive, else its version.
pub(super) fn image(app: &App, instance: &Instance) -> String {
    let Some(module) = instance.module.as_deref() else {
        return String::new();
    };
    let registry = &app.plugin_registry;
    registry
        .archive_sha256(module)
        .or_else(|| registry.resolve(module).map(|row| row.version))
        .unwrap_or_default()
}

/// An instance's revision: what its list row's ETag and the deployment's `kinds_revision` are
/// built from.
fn revision(app: &App, instance: &Instance) -> String {
    sha(format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        instance.category,
        instance.kind,
        instance.id,
        image(app, instance),
        digest_of(&instance.config),
        super::generation::config_etag(app)
    )
    .as_bytes())
}

/// The digest over every instance of `app`: the `/kinds` ETag.
fn compute_revision(app: &App) -> String {
    let instances = inventory(app);
    let mut text = String::new();
    for kind in kinds_of(&instances) {
        text.push_str(&kind.0);
        text.push('\n');
    }
    for instance in &instances {
        text.push_str(&revision(app, instance));
        text.push('\n');
    }
    sha(text.as_bytes())[..32].to_owned()
}

/// `kinds_revision` for `app`'s generation, computed once per generation and kept.
pub(crate) fn kinds_revision(app: &App) -> String {
    let at = (
        app.config_generation
            .load(std::sync::atomic::Ordering::Acquire),
        app.config_version,
    );
    let kept = &app.admin_state().kinds_revision;
    if let Some((when, revision)) = kept
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
    {
        if *when == at {
            return revision.clone();
        }
    }
    let revision = compute_revision(app);
    *kept
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((at, revision.clone()));
    revision
}

/// Every kind that exists: each category's own kind, and one per registered plane. `(kind,
/// category)`, in kind order.
fn kinds_of(instances: &[Instance]) -> Vec<(String, &'static str)> {
    let mut kinds: std::collections::BTreeMap<String, &'static str> = CATEGORIES
        .iter()
        .filter(|c| **c != "plane")
        .map(|c| ((*c).to_owned(), *c))
        .collect();
    for decl in busbar_kernel::plane_driver::registry::plane_decls() {
        kinds.insert(plane_kind(decl.key), "plane");
    }
    for instance in instances {
        kinds.insert(instance.kind.clone(), instance.category);
    }
    kinds.into_iter().collect()
}

/// The views an instance offers. Core's routing subsystem serves its member view and core's trust
/// subsystem its four trust views (TRUST-ADMIN-PRODUCER-DESIGN r3 §3.4); the rest of core's views
/// arrive with the core instances (MR15) and plugin views with MIN-3 (MR16).
fn views_of(instance: &Instance) -> Vec<Descriptor> {
    let declared = match (instance.category, instance.id.as_str()) {
        ("core", "process") => vec![nodes_descriptor()],
        ("core", "routing") => vec![routing_descriptor()],
        ("core", "trust") => super::trust_inventory::descriptors(),
        _ => return Vec::new(),
    };
    let (kept, dropped) = views::admitted(&declared);
    debug_assert!(
        dropped.is_empty(),
        "core's own descriptors are valid: {}",
        dropped
            .iter()
            .map(|why| why.0.as_str())
            .collect::<Vec<_>>()
            .join("; ")
    );
    kept
}

/// The `core/process` view `nodes` (the admin API 1.6 single-shape design §10.1): every node the Store holds a lease
/// row for, so a client can prove it reads the whole deployment. Node ids, roles and lease times are
/// topology, so they are read here with `kinds:read`, not on `/info`.
fn nodes_descriptor() -> Value {
    busbar_contract::json::json!({
        "view": "nodes",
        "title": "Nodes",
        "shape": "table",
        "fields": [
            {"name": "node_id", "label": "Node", "type": "string", "unit": null, "format": null, "role": "id"},
            {"name": "role", "label": "Role", "type": "string", "unit": null, "format": null, "role": "dimension"},
            {"name": "state", "label": "Lease", "type": "string", "unit": null, "format": null, "role": "status"},
            {"name": "started_at_ms", "label": "Started", "type": "time", "unit": null, "format": null, "role": "time"},
            {"name": "last_seen_at_ms", "label": "Last seen", "type": "time", "unit": null, "format": null, "role": "time"}
        ],
        "default_sort": "node_id",
        "filters": ["node_id", "role"],
        "time": null,
        "step_options": []
    })
}

/// The words of the plane whose member sets core's routing subsystem serves (the fallback plane:
/// its route tables are the ones `list_routing_detailed` reads), as that plane declares them;
/// core's own when no admitted plane is the fallback.
fn routing_words() -> busbar_contract::member_set::MemberSetWords {
    busbar_kernel::plane_driver::registry::plane_decls()
        .iter()
        .find(|decl| decl.fallback)
        .map_or(busbar_contract::member_set::MemberSetWords::CORE, |decl| {
            decl.declaration.words
        })
}

/// The routing view's id and its member-set field name: the routing plane's words (`sets`, `set`),
/// each folded to an id so a word with a space still names a view. The member field is the routing
/// row's own key (`MemberStatusView::member`), so it is not read off the plane here: the row would not carry it.
fn routing_ids() -> (String, String) {
    let words = routing_words();
    (plane_kind(words.sets), plane_kind(words.set))
}

/// `word` with its first letter upper-cased: a field label read off a declared word.
fn capitalized(word: &str) -> String {
    let mut chars = word.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// The `core/routing` member view: every member of every member set of the routing plane, its
/// view id, title and member-set field read off that plane's declared words.
fn routing_descriptor() -> Value {
    let words = routing_words();
    let (view, set) = routing_ids();
    let title = format!("{} members", capitalized(words.set));
    let set_label = capitalized(words.set);
    let member_label = capitalized(words.member);
    busbar_contract::json::json!({
        "view": view,
        "title": title,
        "shape": "table",
        "fields": [
            {"name": set, "label": set_label, "type": "string", "unit": null, "format": null, "role": "dimension"},
            {"name": "member", "label": member_label, "type": "string", "unit": null, "format": null, "role": "id"},
            {"name": "provider", "label": "Provider", "type": "string", "unit": null, "format": null, "role": "dimension"},
            {"name": "weight", "label": "Weight", "type": "int", "unit": "count", "format": null, "role": "measure"},
            {"name": "usable", "label": "Usable", "type": "bool", "unit": null, "format": null, "role": "status"},
            {"name": "cooldown_remaining_seconds", "label": "Cooldown left", "type": "int", "unit": "s", "format": null, "role": "measure"},
            {"name": "available_concurrency", "label": "Free slots", "type": "int", "unit": "count", "format": null, "role": "measure"},
            {"name": "inflight", "label": "In flight", "type": "int", "unit": "count", "format": null, "role": "measure"},
            {"name": "latency_ms", "label": "Latency", "type": "float", "unit": "ms", "format": null, "role": "measure"},
            {"name": "ok", "label": "Succeeded", "type": "int", "unit": "count", "format": null, "role": "measure"},
            {"name": "err", "label": "Failed", "type": "int", "unit": "count", "format": null, "role": "measure"},
            {"name": "dead", "label": "Dead", "type": "bool", "unit": null, "format": null, "role": "status"},
            {"name": "trip_count", "label": "Trips", "type": "int", "unit": "count", "format": null, "role": "measure"},
            {"name": "last_trip_at", "label": "Last trip", "type": "time", "unit": null, "format": null, "role": "time"}
        ],
        "default_sort": set,
        "filters": [set, "member"],
        "time": null,
        "step_options": []
    })
}

/// Why a declared view's rows could not be read.
enum ViewRefused {
    /// The view is not one this instance serves.
    Unknown,
    /// The view is declared but cannot be answered now (r3 §6): 503 `view_unavailable`.
    Unavailable(String),
    /// The view's source failed.
    Failed,
}

/// The source rows of one view, as objects keyed by field name.
async fn view_items(
    app: Arc<App>,
    trust: Option<&TrustReadout>,
    instance: &Instance,
    view: &str,
) -> Result<Vec<Value>, ViewRefused> {
    if instance.category == "core" && instance.id == "trust" {
        return match super::trust_inventory::rows(trust, view).await {
            None => Err(ViewRefused::Unknown),
            Some(Ok(rows)) => Ok(rows),
            Some(Err(why)) => Err(ViewRefused::Unavailable(why.0)),
        };
    }
    if instance.category == "core" && instance.id == "process" && view == "nodes" {
        let Some(live) = busbar_kernel::persistence::boot_identity::live() else {
            return Err(ViewRefused::Unavailable(
                "this process has not booted its Store yet".into(),
            ));
        };
        let nodes = live.nodes().await.map_err(|_| ViewRefused::Failed)?;
        return Ok(nodes
            .into_iter()
            .map(|node| {
                busbar_contract::json::json!({
                    "node_id": node.node_id,
                    "role": node.role,
                    "state": node.state,
                    "started_at_ms": node.started_at.saturating_mul(1000),
                    "last_seen_at_ms": node.last_seen_at.saturating_mul(1000),
                })
            })
            .collect());
    }
    let (routing_view, set_field) = routing_ids();
    if instance.category == "core" && instance.id == "routing" && view == routing_view {
        let detailed = crate::v1::service::AdminService::new(app)
            .list_routing_detailed()
            .await
            .map_err(|_| ViewRefused::Failed)?;
        let mut rows = Vec::new();
        for entry in detailed.items {
            let entry = super::config_tree::foreign(&entry);
            let name = entry.get("name").cloned().unwrap_or_default();
            for member in entry
                .get("members")
                .and_then(|m| m.as_array())
                .map(|m| m.to_vec())
                .unwrap_or_default()
            {
                let mut row = member.into_object().unwrap_or_default();
                row.insert(&set_field, name.clone());
                if let Some(at) = row.get(&"last_trip_at").and_then(|t| t.as_u64()) {
                    row.insert("last_trip_at", Value::from(at.saturating_mul(1000)));
                }
                rows.push(Value::from(row));
            }
        }
        return Ok(rows);
    }
    Err(ViewRefused::Unknown)
}

fn plugin_of(app: &App, instance: &Instance) -> Value {
    if instance.category == "core" {
        return Value::new_null();
    }
    let module = match (&instance.module, instance.plane) {
        (Some(module), _) => module.as_str(),
        (None, Some(decl)) => decl.key,
        (None, None) => return Value::new_null(),
    };
    let row = app.plugin_registry.resolve(module);
    // A linked MIN-3 image is named by its identity, never by the word the operator configured it with.
    let name = match row.as_ref() {
        Some(row) => row.name.clone(),
        None => linked_identity(instance.category, module).unwrap_or_else(|| module.to_owned()),
    };
    let mut plugin = Map::new();
    plugin.insert("name", Value::from(name.as_str()));
    plugin.insert(
        "version",
        row.as_ref()
            .map_or_else(Value::new_null, |r| Value::from(r.version.as_str())),
    );
    plugin.insert(
        "publisher",
        match row.as_ref().map(|r| &r.trust) {
            Some(busbar_contract::plugin_rows::Trust::Trusted { publisher, .. }) => {
                Value::from(publisher.as_str())
            }
            _ => Value::new_null(),
        },
    );
    plugin.insert("key_fingerprint", Value::new_null());
    Value::from(plugin)
}

/// The admission check core holds for a plugin instance: whether its module resolved to an
/// admitted row (or is built in), and if a skipped plugin matches it, why it was skipped.
fn admission(app: &App, instance: &Instance) -> (&'static str, Value) {
    let Some(module) = instance.module.as_deref() else {
        return ("ok", Value::new_null());
    };
    let registry = &app.plugin_registry;
    if registry.resolve(module).is_some() {
        return ("ok", Value::from("admitted"));
    }
    match registry.unresolved_reason(module) {
        Some(skipped) => (
            "failed",
            Value::from(format!("not admitted: {}", skipped.code).as_str()),
        ),
        None => ("ok", Value::from("built in")),
    }
}

fn now_secs() -> u64 {
    busbar_kernel::store::now()
}

fn health_row(check: &str, status: &str, detail: Value) -> Value {
    let mut row = Map::new();
    row.insert("check", Value::from(check));
    row.insert("status", Value::from(status));
    // The checks core holds are facts of the running generation, observed when it started.
    row.insert(
        "observed_at",
        Value::from(crate::v1::service::started_at().unwrap_or(0)),
    );
    row.insert("detail", detail);
    row.insert("text", Value::new_null());
    row.insert("plugin_diag", Value::new_null());
    Value::from(row)
}

fn health_of(app: &App, trust: Option<&TrustReadout>, instance: &Instance) -> Vec<Value> {
    if instance.category == "core" && instance.id == "trust" {
        // r3 §6: whether native trust custody is installed and its verdicts can be kept.
        let (status, detail) = super::trust_inventory::custody(trust);
        return vec![health_row("custody", status, Value::from(detail))];
    }
    if instance.category == "core" {
        return Vec::new();
    }
    let (status, detail) = admission(app, instance);
    let mut health = vec![health_row("admission", status, detail)];
    if instance.category == "store" {
        health.push(health_row(
            "store",
            "ok",
            Value::from("serving this generation"),
        ));
    }
    health
}

/// The list row's `state`: core's word for the instance, from its health checks. A failed
/// instance's `reason` names the first failing check and carries its detail (r3 §6, A-N9).
fn status_of(app: &App, trust: Option<&TrustReadout>, instance: &Instance) -> Value {
    let health = health_of(app, trust, instance);
    let failed = health
        .iter()
        .find(|check| check.get("status").and_then(|s| s.as_str()) == Some("failed"));
    let mut state = Map::new();
    state.insert(
        "status",
        Value::from(if failed.is_some() { "failed" } else { "ok" }),
    );
    state.insert(
        "since",
        Value::from(crate::v1::service::started_at().unwrap_or(0)),
    );
    if let Some(check) = failed {
        let text = |member: &str| {
            check
                .get(member)
                .and_then(|value| value.as_str())
                .unwrap_or_default()
                .to_owned()
        };
        let mut reason = Map::new();
        reason.insert("code", Value::from(text("check").as_str()));
        reason.insert("message", Value::from(text("detail").as_str()));
        reason.insert("text", Value::new_null());
        reason.insert("plugin_diag", Value::new_null());
        state.insert("reason", Value::from(reason));
    } else {
        state.insert("reason", Value::new_null());
    }
    Value::from(state)
}

/// The instance's `D_SCHEMA`, as declared, with `x-sensitive: true` beside every
/// `x-busbar-secret`.
pub(super) fn config_schema(app: &App, instance: &Instance) -> Value {
    let Some(module) = instance.module.as_deref() else {
        return Value::new_null();
    };
    let Some(text) = app
        .plugin_registry
        .resolve(module)
        .and_then(|row| row.settings_schema)
    else {
        return Value::new_null();
    };
    let Ok(mut schema) = busbar_contract::json::parse_value(text.as_bytes()) else {
        return Value::new_null();
    };
    mark_sensitive(&mut schema);
    schema
}

fn mark_sensitive(schema: &mut Value) {
    use busbar_contract::json::JsonValueMutTrait;
    if let Some(items) = schema.as_array_mut() {
        for item in items.iter_mut() {
            mark_sensitive(item);
        }
        return;
    }
    let Some(members) = schema.as_object_mut() else {
        return;
    };
    let secret = members
        .get(&"x-busbar-secret")
        .is_some_and(|s| s.as_bool() != Some(false) && !s.is_null());
    for (_, member) in members.iter_mut() {
        mark_sensitive(member);
    }
    if secret {
        members.insert("x-sensitive", Value::from(true));
    }
}

/// Links (§5.3): every position the schema annotates `x-busbar-ref: <category>` names a related
/// instance `{kind, id}`. Core knows only categories.
pub(crate) fn links(schema: &Value, config: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    walk_links(schema, config, &mut out);
    out
}

fn walk_links(schema: &Value, config: &Value, out: &mut Vec<Value>) {
    if let Some(category) = schema.get("x-busbar-ref").and_then(|c| c.as_str()) {
        if CATEGORIES.contains(&category) {
            let ids: Vec<&str> = match config.as_array() {
                Some(items) => items.iter().filter_map(|i| i.as_str()).collect(),
                None => config.as_str().into_iter().collect(),
            };
            for id in ids {
                let mut link = Map::new();
                link.insert("kind", Value::from(category));
                link.insert("id", Value::from(id));
                out.push(Value::from(link));
            }
            return;
        }
    }
    if let (Some(properties), Some(members)) = (
        schema.get("properties").and_then(|p| p.as_object()),
        config.as_object(),
    ) {
        for (name, sub) in properties.iter() {
            if let Some(value) = members.get(&name) {
                walk_links(sub, value, out);
            }
        }
    }
    if let (Some(items), Some(values)) = (schema.get("items"), config.as_array()) {
        for value in values.iter() {
            walk_links(items, value, out);
        }
    }
}

/// `runtime.plane` (§5.3): what core holds about a plane instance, read off the registry, the
/// instance's served seat and the refresh report: its declaration (`facts`), the ROUTE_ADMIN routes
/// the plane's seats mount (`routes`, [`plane_routes`], the same table `GET /openapi.json` reads
/// their fragments off), its declared data and upgrade routes (`data_routes`, the engine's own route
/// listing, the architecture rulings 3: empty when no seat of the instance is served; only the routes the
/// listener plan mounts are listed, PM D-ENGINE-OWNER-Q-2, and the boot log names each one it
/// withholds) and its
/// last provider refresh. Nothing is served that core never fills (the door-era `collisions`,
/// `claims` and `egress` lists are gone).
pub(crate) fn plane_runtime(app: &App, decl: &PlaneDecl) -> Value {
    let routes = plane_routes(&app.port_seats, decl.key);
    let data_routes = app
        .port_seats
        .iter()
        .find(|seat| seat.instance == decl.key)
        .map(|seat| {
            declared_routes(seat.driver.routes(), |route| {
                seat.driver.route_mounted(route)
            })
        })
        .unwrap_or_default();
    let refresh = app
        .plane_refresh
        .snapshot()
        .planes
        .into_iter()
        .rev()
        .find(|p| p.plane == decl.key)
        .map_or_else(Value::new_null, |p| super::config_tree::foreign(&p));
    let mut plane = Map::new();
    plane.insert("facts", plane_facts(decl));
    plane.insert("routes", Value::from(routes));
    plane.insert("data_routes", Value::from(data_routes));
    plane.insert("last_refresh", refresh);
    Value::from(plane)
}

/// One row per route a plane instance declares for the data listeners: its data routes and its
/// ROUTE_UPGRADE routes (`surface`), each with the HTTP methods it declares, its path pattern as
/// the plane declared it and the auth classes it runs under (§12.11). Admin, line and recovery
/// routes are not on the data listeners and are not listed here.
fn declared_routes(
    routes: &busbar_kernel::plane_driver::port_routes::PortRoutes,
    mounted_route: impl Fn(u32) -> bool,
) -> Vec<Value> {
    use busbar_contract::route::{
        METHOD_DELETE, METHOD_GET, METHOD_PATCH, METHOD_POST, METHOD_PUT,
    };
    // Core-derived admission bits (the route class decides them; no plugin states a mask).
    use busbar_plugin_abi::vocab::route1::{
        WHO_OPERATOR as AUTH_OPERATOR, WHO_OPTIONAL as AUTH_OPTIONAL,
        WHO_PRINCIPAL as AUTH_PRINCIPAL, WHO_PUBLIC as AUTH_PUBLIC,
        WHO_SIGNED_INGRESS as AUTH_SIGNED_INGRESS, WHO_TICKET as AUTH_TICKET,
    };
    // The five verbs a data route is mounted on (the root's `port_mount::methods_of`).
    const METHODS: [(u32, &str); 5] = [
        (METHOD_GET, "GET"),
        (METHOD_POST, "POST"),
        (METHOD_PUT, "PUT"),
        (METHOD_PATCH, "PATCH"),
        (METHOD_DELETE, "DELETE"),
    ];
    const CLASSES: [(u32, &str); 6] = [
        (AUTH_PRINCIPAL, "principal"),
        (AUTH_OPTIONAL, "optional"),
        (AUTH_PUBLIC, "public"),
        (AUTH_TICKET, "ticket"),
        (AUTH_SIGNED_INGRESS, "signed_ingress"),
        (AUTH_OPERATOR, "operator"),
    ];
    let named = |mask: u32, table: &[(u32, &'static str)]| {
        Value::from(
            table
                .iter()
                .filter(|(bit, _)| mask & bit != 0)
                .map(|(_, word)| Value::from(*word))
                .collect::<Vec<_>>(),
        )
    };
    routes
        .data
        .iter()
        .map(|mounted| ("data", mounted))
        .chain(routes.upgrade.iter().map(|mounted| ("upgrade", mounted)))
        .filter(|(_, mounted)| mounted_route(mounted.route))
        .map(|(surface, mounted)| {
            let mut row = Map::new();
            row.insert("route", Value::from(mounted.route));
            row.insert("surface", Value::from(surface));
            row.insert("methods", named(mounted.methods, &METHODS[..]));
            row.insert("path", Value::from(&*mounted.pattern));
            row.insert("auth", named(mounted.effective, &CLASSES[..]));
            Value::from(row)
        })
        .collect()
}

/// The request methods a route's method mask can name, in the order a route row lists them.
const ROUTE_METHODS: [&str; 9] = [
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE",
];

/// One row per admin route of plane instance `key`'s seats: `{route, path, methods}`, the path
/// under the admin mount and the methods its mask admits.
pub(crate) fn plane_routes(
    seats: &[busbar_kernel::plane_driver::port::PortSeat],
    key: &str,
) -> Vec<Value> {
    seats
        .iter()
        .filter(|seat| seat.instance == key)
        .flat_map(|seat| seat.driver.routes().admin.iter())
        .map(|mounted| {
            let methods = ROUTE_METHODS
                .iter()
                .filter(|name| mounted.methods & busbar_contract::route::method_bit(name) != 0)
                .map(|name| Value::from(*name))
                .collect::<Vec<_>>();
            let mut row = Map::new();
            row.insert("route", Value::from(mounted.route));
            row.insert("path", Value::from(super::ap(&mounted.pattern).as_str()));
            row.insert("methods", Value::from(methods));
            Value::from(row)
        })
        .collect()
}

/// A plane's declaration (what `/plane-facts` served before 1.6.0).
pub(crate) fn plane_facts(decl: &busbar_kernel::plane_driver::registry::PlaneDeclaration) -> Value {
    let words =
        |list: &[&str]| Value::from(list.iter().map(|w| Value::from(*w)).collect::<Vec<_>>());
    let mut facts = Map::new();
    facts.insert("plane", Value::from(decl.key));
    facts.insert("fallback", Value::from(decl.fallback));
    facts.insert("config_section", Value::from(decl.config_section));
    // The plane's one root config term (D_ROOT_TERM): the section it declares is that term.
    facts.insert("root_term", Value::from(decl.config_section));
    facts.insert("owned_config_sections", words(decl.owned_config_sections));
    facts.insert("scope_kinds", words(decl.scope_kinds));
    facts.insert("subject_noun", Value::from(decl.subject_noun));
    facts.insert("admin_noun", Value::from(decl.admin_noun));
    facts.insert("audit_kind", Value::from(decl.audit_kind));
    facts.insert("signing", Value::from(decl.signing_domain.is_some()));
    facts.insert(
        "billable_classes",
        Value::from(
            decl.billable_classes
                .iter()
                .map(|c| {
                    let mut row = Map::new();
                    row.insert("class", Value::from(c.class));
                    row.insert("family", Value::from(c.family));
                    Value::from(row)
                })
                .collect::<Vec<_>>(),
        ),
    );
    // The sums this plane instance declared over its own classes (D_UNIT_SUM), in declared order:
    // each `{name, classes}`. A sum belongs to the row of the instance that declared it.
    let sums = busbar_kernel::governance::units::declared_sums()
        .iter()
        .filter(|sum| *sum.plane == *decl.key);
    facts.insert(
        "unit_sums",
        Value::from(
            sums.clone()
                .map(|sum| {
                    let mut row = Map::new();
                    row.insert("name", Value::from(&*sum.name));
                    row.insert(
                        "classes",
                        Value::from(
                            sum.classes
                                .iter()
                                .map(|class| Value::from(&**class))
                                .collect::<Vec<_>>(),
                        ),
                    );
                    Value::from(row)
                })
                .collect::<Vec<_>>(),
        ),
    );
    // Every name the rate card, a limit and a budget accept for this plane, in one list: its
    // classes that are not fee units, then its sums.
    facts.insert(
        "units",
        Value::from(
            decl.billable_classes
                .iter()
                .map(|c| c.class)
                .filter(|class| !decl.fee_units.contains(class))
                .chain(sums.map(|sum| &*sum.name))
                .map(Value::from)
                .collect::<Vec<_>>(),
        ),
    );
    facts.insert("fee_units", words(decl.fee_units));
    facts.insert(
        "metric_families",
        Value::from(
            decl.metric_families
                .iter()
                .map(|m| {
                    let mut row = Map::new();
                    row.insert("name", Value::from(m.name));
                    row.insert("kind", Value::from(m.kind));
                    row.insert("label_keys", words(m.label_keys));
                    Value::from(row)
                })
                .collect::<Vec<_>>(),
        ),
    );
    facts.insert(
        "served_op_classes",
        Value::from(
            decl.served_op_classes
                .iter()
                .map(|s| {
                    let mut row = Map::new();
                    row.insert("op", Value::from(s.op.as_str()));
                    row.insert("name", Value::from(s.name));
                    Value::from(row)
                })
                .collect::<Vec<_>>(),
        ),
    );
    facts.insert("record_kinds", words(decl.record_kinds));
    Value::from(facts)
}

/// `runtime` (§5.3): closed, core-written for every plugin instance, `null` for core's own.
/// Members core does not hold yet are `null` until MIN-3 (MR16).
fn runtime_of(app: &App, instance: &Instance) -> Value {
    if instance.category == "core" {
        return Value::new_null();
    }
    let mut runtime = Map::new();
    for member in [
        "settings",
        "watchdog",
        "crossings",
        "dispatch",
        "open",
        "records",
        "scrub",
    ] {
        runtime.insert(member, Value::new_null());
    }
    runtime.insert(
        "plane",
        instance
            .plane
            .map_or_else(Value::new_null, |decl| plane_runtime(app, decl)),
    );
    Value::from(runtime)
}

/// A plane's provider protocols (DD-5) and the provider-entry schema its seated image declares.
/// The door can supply additional protocol words. Only the opened image supplies the schema.
fn add_provider_members(
    members: &mut Map,
    seats: &[busbar_kernel::plane_driver::port::PortSeat],
    instance: &Instance,
) {
    let Some(decl) = instance.plane else { return };
    let ports: Vec<_> = seats
        .iter()
        .map(|seat| (seat.instance.as_str(), seat.driver.port()))
        .collect();
    let words = plane_protocols(
        &instance.id,
        ports.iter().map(|(name, port)| (*name, port.protocols())),
        (decl.provider_protocols)(decl),
    );
    members.insert(
        "provider_protocols",
        Value::from(words.into_iter().map(Value::from).collect::<Vec<_>>()),
    );
    if let Some(schema) = plane_provider_schema(
        &instance.id,
        ports
            .iter()
            .map(|(name, port)| (*name, port.provider_schema())),
    ) {
        members.insert("provider_schema", schema);
    }
}

fn plane_provider_schema<'a>(
    key: &str,
    mut seats: impl Iterator<Item = (&'a str, Option<&'a str>)>,
) -> Option<Value> {
    let (_, schema) = seats.find(|(instance, _)| *instance == key)?;
    busbar_contract::json::parse_value(schema?.as_bytes())
        .ok()
        .filter(|value| value.is_object())
}

/// The words of plane instance `key`: what every seat of `key` states, in its order, then `door`;
/// each word once.
fn plane_protocols<'a>(
    key: &str,
    seats: impl Iterator<Item = (&'a str, &'a [Box<str>])>,
    door: &'a [&'a str],
) -> Vec<&'a str> {
    let stated = seats
        .filter(|(instance, _)| *instance == key)
        .flat_map(|(_, words)| words.iter().map(|word| &**word));
    let mut out: Vec<&str> = Vec::new();
    for word in stated.chain(door.iter().copied()) {
        if !out.contains(&word) {
            out.push(word);
        }
    }
    out
}

fn quoted(revision: &str) -> String {
    format!("\"{revision}\"")
}

/// A list row (§5.3): `id`, `name`, `plugin`, `state`, `labels`, `etag`.
fn list_row(app: &App, trust: Option<&TrustReadout>, instance: &Instance) -> Value {
    let mut row = Map::new();
    row.insert("id", Value::from(instance.id.as_str()));
    row.insert("name", Value::from(instance.id.as_str()));
    row.insert("plugin", plugin_of(app, instance));
    row.insert("state", status_of(app, trust, instance));
    row.insert("labels", Value::from(Map::new()));
    row.insert(
        "etag",
        Value::from(quoted(&revision(app, instance)[..32]).as_str()),
    );
    Value::from(row)
}

/// The `core/trust` state schema's component name in the embedded document (r3 §3.3).
pub(crate) const CORE_STATE_TRUST: &str = "CoreState_trust";

/// The `core/durability` state schema's component name in the embedded document.
pub(crate) const CORE_STATE_DURABILITY: &str = "CoreState_durability";

/// The `core/process` state schema's component name in the embedded document.
pub(crate) const CORE_STATE_PROCESS: &str = "CoreState_process";

/// The `core/process` state (the admin API 1.6 single-shape design r3.3 section 10.1): `crypto` is exactly
/// `{backend, module, api, validated_mode, validation}`, the linked crypto backend's `NAME`,
/// `module_version()` and contract `API`, and the one validated-mode answer `/info.crypto` serves.
fn process_state() -> Value {
    use busbar_contract::crypto;
    let mut state_crypto = Map::new();
    state_crypto.insert("backend", Value::from(crypto::BACKEND));
    state_crypto.insert("module", Value::from(crypto::module_version()));
    state_crypto.insert("api", Value::from(crypto::API));
    state_crypto.insert("validated_mode", Value::from(crypto::VALIDATED_MODE));
    state_crypto.insert(
        "validation",
        crypto::VALIDATION.map_or_else(Value::new_null, Value::from),
    );
    let mut state = Map::new();
    state.insert("crypto", Value::from(state_crypto));
    Value::from(state)
}

/// The `core/durability` state (the admin API 1.6 single-shape design section 10.1): `store.persistence` is whether
/// configuration changes made through the API are kept in the Store and survive a restart (`false`
/// when the configuration is locked and API configuration changes are refused).
fn durability_state(app: &App) -> Value {
    let mut store = Map::new();
    store.insert("persistence", Value::from(app.overlay_path.is_some()));
    let mut state = Map::new();
    state.insert("store", Value::from(store));
    Value::from(state)
}

/// One component schema of the installed `openapi.json`, with its `$ref`s to other components
/// inlined so a Describe `state_schema` stands alone (r5 §5.5); `null` when no document is
/// installed or the installed document does not carry it.
fn embedded_schema(name: &str) -> Value {
    static COMPONENTS: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    if !super::handlers::openapi_installed() {
        return Value::new_null();
    }
    let components = COMPONENTS.get_or_init(|| {
        busbar_contract::json::parse_value(super::handlers::openapi_json().as_bytes())
            .ok()
            .and_then(|doc| busbar_contract::json::pointer(&doc, "/components/schemas").cloned())
            .unwrap_or_else(Value::new_null)
    });
    components
        .get(name)
        .map_or_else(Value::new_null, |schema| inline_refs(components, schema, 0))
}

fn inline_refs(components: &Value, schema: &Value, depth: usize) -> Value {
    const PREFIX: &str = "#/components/schemas/";
    // The embedded document is core's own; the bound only stops a self-referencing type.
    if depth > 32 {
        return schema.clone();
    }
    if let Some(target) = schema
        .get("$ref")
        .and_then(|reference| reference.as_str())
        .and_then(|reference| reference.strip_prefix(PREFIX))
        .and_then(|name| components.get(name))
    {
        return inline_refs(components, target, depth + 1);
    }
    if let Some(object) = schema.as_object() {
        let mut out = Map::new();
        for (member, value) in object.iter() {
            out.insert(member, inline_refs(components, value, depth + 1));
        }
        return Value::from(out);
    }
    if let Some(items) = schema.as_array() {
        return Value::from(
            items
                .iter()
                .map(|item| inline_refs(components, item, depth + 1))
                .collect::<Vec<_>>(),
        );
    }
    schema.clone()
}

/// Describe (§5.3): exactly the list-row members and `config`, `config_schema`, `state`,
/// `state_schema`, `runtime`, `health`, `links`, `views`, `actions`. `state` and `state_schema`
/// are the instance's own answer: core writes nothing into them, and before MIN-3 (plugins) and
/// the core instances (MR15) there is none, so they are `null`. Core's trust subsystem answers its
/// own (TRUST-ADMIN-PRODUCER-DESIGN r3 §3.4): the trust book's state, against `CoreState_trust`;
/// so do `core/durability` and `core/process` (the admin API 1.6 single-shape design §10.1).
pub(crate) fn describe_of(app: &App, trust: Option<&TrustReadout>, instance: &Instance) -> Value {
    let Some(mut members) = list_row(app, trust, instance).into_object() else {
        return Value::new_null();
    };
    let schema = config_schema(app, instance);
    let settings = instance
        .config
        .get("settings_public")
        .cloned()
        .unwrap_or_else(|| instance.config.clone());
    members.insert("config", instance.config.clone());
    members.insert("links", Value::from(links(&schema, &settings)));
    members.insert("config_schema", schema);
    if instance.category == "core" && instance.id == "trust" {
        members.insert("state", super::trust_inventory::state(trust));
        members.insert("state_schema", embedded_schema(CORE_STATE_TRUST));
    } else if instance.category == "core" && instance.id == "process" {
        members.insert("state", process_state());
        members.insert("state_schema", embedded_schema(CORE_STATE_PROCESS));
    } else if instance.category == "core" && instance.id == "durability" {
        members.insert("state", durability_state(app));
        members.insert("state_schema", embedded_schema(CORE_STATE_DURABILITY));
    } else {
        members.insert("state", Value::new_null());
        members.insert("state_schema", Value::new_null());
    }
    members.insert("runtime", runtime_of(app, instance));
    add_provider_members(&mut members, &app.port_seats, instance);
    members.insert("health", Value::from(health_of(app, trust, instance)));
    members.insert(
        "views",
        Value::from(
            views_of(instance)
                .into_iter()
                .map(|d| d.served)
                .collect::<Vec<_>>(),
        ),
    );
    let (management, actions) = super::instance_settings::discovery(app, instance);
    members.insert("management", management);
    members.insert("actions", actions);
    Value::from(members)
}

fn invalid(what: &str) -> Response {
    err_json_cond(
        &AdminError::Validation(format!("invalid `{what}`")),
        Cond::InvalidQueryValue,
    )
}

fn unknown(what: String) -> Response {
    err_json_cond(&AdminError::not_found(what), Cond::UnknownResource)
}

fn refuse_unknown(q: &HashMap<String, String>, allowed: &[&str]) -> Option<Response> {
    q.keys()
        .find(|k| !allowed.contains(&k.as_str()))
        .map(|k| invalid(&format!("{k}: this read takes {}", allowed.join(", "))))
}

fn send(value: &Value, etag: Option<&str>) -> Response {
    let Ok(bytes) = busbar_contract::json::to_vec(value) else {
        return err_json(&AdminError::Internal);
    };
    let mut response = (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            busbar_contract::protocol::APPLICATION_JSON,
        )],
        bytes,
    )
        .into_response();
    if let Some(value) = etag.and_then(|e| HeaderValue::from_str(e).ok()) {
        response.headers_mut().insert(header::ETAG, value);
    }
    response
}

/// Whether `If-None-Match` names `etag` (weakly compared) or is `*`.
fn not_modified(headers: &axum::http::HeaderMap, etag: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|tag| tag.trim().trim_start_matches("W/"))
        .any(|tag| tag == "*" || tag == etag)
}

fn page(items: Vec<Value>, next_cursor: Option<String>) -> Value {
    let mut body = Map::new();
    body.insert("items", Value::from(items));
    body.insert(
        "next_cursor",
        next_cursor.map_or_else(Value::new_null, |c| Value::from(c.as_str())),
    );
    Value::from(body)
}

/// `GET /kinds[?category=]`.
pub(crate) async fn list(
    State(handle): State<Arc<AppHandle>>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Some(refused) = refuse_unknown(&q, LIST_PARAMS) {
        return refused;
    }
    let category = q.get("category").map(String::as_str);
    if category.is_some_and(|c| !CATEGORIES.contains(&c)) {
        return invalid(&format!(
            "category: expected one of {}",
            CATEGORIES.join(", ")
        ));
    }
    let filter = super::cursor::filter_digest(&q, &["category"]);
    let w = match super::cursor::window(&q, "kinds", &filter, LIST_LIMIT_DEFAULT) {
        Ok(w) => w,
        Err(response) => return *response,
    };
    let app = super::response_snapshot(handle.load()).await;
    let revision = quoted(&kinds_revision(&app));
    if not_modified(&headers, &revision) {
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        if let Ok(value) = HeaderValue::from_str(&revision) {
            response.headers_mut().insert(header::ETAG, value);
        }
        return response;
    }
    let instances = inventory(&app);
    let rows: Vec<Value> = kinds_of(&instances)
        .into_iter()
        .filter(|(_, c)| category.is_none_or(|wanted| wanted == *c))
        .map(|(kind, category)| kind_row(&app, &kind, category, &instances))
        .collect();
    let paged = super::cursor::keyset(
        rows,
        &w,
        "kinds",
        &filter,
        |row| {
            row.get("kind")
                .and_then(|k| k.as_str())
                .unwrap_or_default()
                .to_owned()
        },
        false,
    );
    send(&page(paged.items, paged.next_cursor), Some(&revision))
}

/// What a plane kind's `/kinds` row says of its plane: the root term the image declared, the key
/// member that grants it (`grant_field`) and whether the document writes that section (`served`).
/// A linked plane whose section is absent is not opened (LAW 7); discovery still lists it,
/// `served: false`.
pub(crate) fn plane_row_members(
    row: &mut Map,
    decl: &busbar_kernel::plane_driver::registry::PlaneDeclaration,
    configured: bool,
) {
    // The plane's registry key as declared (D110): `kind` folds it to the kind grammar, which a
    // client cannot fold back, so a client that routes on the plane reads it here.
    row.insert("plane", Value::from(decl.key));
    row.insert("root_term", Value::from(decl.config_section));
    // The key member that grants it (the architecture rulings 8), named where every grant field is named; a
    // plane that declares no scope kind can be granted by none.
    let field = decl
        .scope_kinds
        .first()
        .and_then(|kind| busbar_kernel::plane_grants::grant::grant_field(kind));
    row.insert(
        "grant_field",
        field.map_or_else(Value::new_null, |field| Value::from(field.as_str())),
    );
    row.insert("served", Value::from(configured));
}

/// One `/kinds` row (§5.2).
fn kind_row(app: &App, kind: &str, category: &'static str, instances: &[Instance]) -> Value {
    let mine: Vec<&Instance> = instances.iter().filter(|i| i.kind == kind).collect();
    let mut display = Map::new();
    display.insert("label", Value::from(kind));
    display.insert("plural", Value::from(kind));
    display.insert("description", Value::from(kind));
    let views: Vec<Vec<Descriptor>> = mine.iter().map(|i| views_of(i)).collect();
    let uniform = views
        .windows(2)
        .all(|pair| digest_views(&pair[0]) == digest_views(&pair[1]));
    let mut row = Map::new();
    row.insert("kind", Value::from(kind));
    row.insert("category", Value::from(category));
    // A plane kind names the one root config term its image declared (D4): read from the
    // registered declaration, never from a list core keeps.
    let decl = busbar_kernel::plane_driver::registry::plane_decls()
        .iter()
        .find(|decl| plane_kind(decl.key) == kind);
    if let Some(decl) = decl {
        plane_row_members(&mut row, decl, app.plane_configured(decl));
    }
    row.insert("display", Value::from(display));
    row.insert("instance_count", Value::from(mine.len()));
    row.insert(
        "views",
        Value::from(match views.first() {
            Some(first) if uniform => first.iter().map(|d| d.served.clone()).collect(),
            _ => Vec::new(),
        }),
    );
    row.insert(
        "record_attributes",
        record_attributes(decl.map_or(&[][..], |decl| decl.record_attributes)),
    );
    row.insert("descriptors_uniform", Value::from(uniform));
    let digest = digest_of(&Value::from(row.clone()));
    row.insert("etag", Value::from(quoted(&digest[..32]).as_str()));
    Value::from(row)
}

/// THE JSON SCHEMA OF A KIND'S RECORD ATTRIBUTES (§5.2 `record_attributes`): an object of the
/// facts the plane declared its records carry, each the plane's text, by the plane's name and
/// nothing else. Core names none of them: a kind that declares none is the empty object. Each
/// fact states where core fills it from (`source`): `served`, the member that served the unit
/// (constant over a `/usage` member row, so the row holds it), or `named`, what the request named
/// (per unit: on `/records` only, never on a row that sums units) (D394).
pub(crate) fn record_attributes(declared: &[busbar_contract::plane::RecordAttribute]) -> Value {
    use busbar_contract::plane::AttributeSource;
    let mut properties = Map::new();
    for attribute in declared {
        let mut text = Map::new();
        text.insert("type", Value::from("string"));
        text.insert(
            "source",
            Value::from(match attribute.source {
                AttributeSource::Served => "served",
                AttributeSource::Named => "named",
            }),
        );
        properties.insert(attribute.name, Value::from(text));
    }
    let mut schema = Map::new();
    schema.insert("type", Value::from("object"));
    schema.insert("properties", Value::from(properties));
    schema.insert("additionalProperties", Value::from(false));
    Value::from(schema)
}

fn digest_views(views: &[Descriptor]) -> String {
    digest_of(&Value::from(
        views.iter().map(|d| d.served.clone()).collect::<Vec<_>>(),
    ))
}

/// `GET /kinds/{kind}/instances`.
pub(crate) async fn instances(
    State(handle): State<Arc<AppHandle>>,
    Path(kind): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Some(refused) = refuse_unknown(&q, PAGE_PARAMS) {
        return refused;
    }
    let op = format!("kinds.{kind}");
    let w = match super::cursor::window(&q, &op, "", LIST_LIMIT_DEFAULT) {
        Ok(w) => w,
        Err(response) => return *response,
    };
    let app = super::response_snapshot(handle.load()).await;
    let all = inventory(&app);
    if !kinds_of(&all).iter().any(|(k, _)| *k == kind) {
        return unknown(format!("kind `{kind}`"));
    }
    let rows: Vec<Value> = all
        .iter()
        .filter(|i| i.kind == kind)
        .map(|i| list_row(&app, handle.trust(), i))
        .collect();
    let paged = super::cursor::keyset(
        rows,
        &w,
        &op,
        "",
        |row| {
            row.get("id")
                .and_then(|k| k.as_str())
                .unwrap_or_default()
                .to_owned()
        },
        false,
    );
    send(&page(paged.items, paged.next_cursor), None)
}

fn find(all: Vec<Instance>, kind: &str, id: &str) -> Result<Instance, Box<Response>> {
    all.into_iter()
        .find(|i| i.kind == kind && i.id == id)
        .ok_or_else(|| Box::new(unknown(format!("instance `{kind}/{id}`"))))
}

/// `GET /kinds/{kind}/instances/{id}`.
pub(crate) async fn describe(
    State(handle): State<Arc<AppHandle>>,
    Path((kind, id)): Path<(String, String)>,
) -> Response {
    // The action's config ETag and its source/schema must describe one publication. An App's
    // durable-generation counter is shared across snapshots; retaining only its Arc is not a
    // read fence. Use the existing config writer lock for this bounded metadata projection.
    let _guard = busbar_kernel::config::transaction::effect_lock().await;
    let app = handle.load();
    match find(inventory(&app), &kind, &id) {
        Ok(instance) => send(&describe_of(&app, handle.trust(), &instance), None),
        Err(response) => *response,
    }
}

/// `GET /kinds/{kind}/instances/{id}/views/{view}?from_ms&to_ms&step_s&filter&cursor&limit`.
pub(crate) async fn view(
    State(handle): State<Arc<AppHandle>>,
    Path((kind, id, view)): Path<(String, String, String)>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    if let Some((name, _)) = pairs
        .iter()
        .find(|(n, _)| !VIEW_PARAMS.contains(&n.as_str()))
    {
        return invalid(&format!(
            "{name}: a view read takes {}",
            VIEW_PARAMS.join(", ")
        ));
    }
    for (name, value) in &pairs {
        if matches!(name.as_str(), "from_ms" | "to_ms" | "step_s") && value.parse::<u64>().is_err()
        {
            return invalid(&format!("{name}: expected a non-negative integer"));
        }
    }
    let q: HashMap<String, String> = pairs
        .iter()
        .filter(|(n, _)| n == "cursor" || n == "limit")
        .cloned()
        .collect();
    let filter = super::cursor::filter_digest_of_pairs(&pairs);
    let op = format!("view.{kind}.{id}.{view}");
    let w = match super::cursor::window(&q, &op, &filter, LIST_LIMIT_DEFAULT) {
        Ok(w) => w,
        Err(response) => return *response,
    };
    let app = super::response_snapshot(handle.load()).await;
    let instance = match find(inventory(&app), &kind, &id) {
        Ok(instance) => instance,
        Err(response) => return *response,
    };
    let Some(descriptor) = views_of(&instance).into_iter().find(|d| d.view == view) else {
        return unknown(format!("view `{view}` of `{kind}/{id}`"));
    };
    let filters = match views::filters(&descriptor, &pairs) {
        Ok(filters) => filters,
        Err(why) => return invalid(&why),
    };
    let items = match view_items(app.clone(), handle.trust(), &instance, &view).await {
        Ok(items) => items,
        Err(ViewRefused::Unknown) => {
            return unknown(format!("view `{view}` of `{kind}/{id}`"));
        }
        Err(ViewRefused::Unavailable(why)) => {
            return busbar_kernel::admin::gate::admin_error_envelope_details(
                503,
                "unavailable",
                Some("view_unavailable"),
                &format!("view `{view}` of `{kind}/{id}` is unavailable: {why}"),
                &Value::from(Map::new()),
            );
        }
        Err(ViewRefused::Failed) => {
            return err_json(&AdminError::Unavailable(format!(
                "view `{view}` of `{kind}/{id}` could not be read"
            )));
        }
    };
    let rows = items
        .iter()
        .map(|item| views::row(&descriptor, item))
        .filter(|row| views::matches(row, &filters))
        .collect();
    let fields = descriptor
        .served
        .get("fields")
        .cloned()
        .unwrap_or_else(|| Value::from(Vec::<Value>::new()));
    let paged = match view_page(&fields, rows, &w, &op, &filter) {
        Ok(page) => page,
        Err(response) => return *response,
    };
    let mut body = Map::new();
    body.insert("fields", fields);
    body.insert("rows", Value::from(paged.items));
    body.insert(
        "next_cursor",
        paged
            .next_cursor
            .map_or_else(Value::new_null, |c| Value::from(c.as_str())),
    );
    body.insert("as_of", Value::from(now_secs().saturating_mul(1000)));
    send(&Value::from(body), None)
}

/// Page the ordered wire rows of one view. A descriptor's `id` fields are filterable,
/// but it does not promise a unique, stable key for each row.
fn view_page(
    fields: &Value,
    rows: Vec<Value>,
    window: &super::cursor::Window,
    op: &str,
    filter: &str,
) -> Result<crate::v1::contract::Page<Value>, Box<Response>> {
    use crate::v1::contract::Page;

    if window.after.is_none() && rows.len() <= window.limit {
        return Ok(Page::single(rows));
    }

    let bytes = busbar_contract::json::to_vec(&(fields, &rows))
        .map_err(|_| Box::new(err_json(&AdminError::Internal)))?;
    let snapshot = busbar_contract::redacted::sha256_hex(&bytes);
    let encode = |offset| super::cursor::encode(op, filter, &format!("s1:{snapshot}:{offset}"));
    let offset = match &window.after {
        None => 0,
        Some(key) => {
            let offset = key
                .strip_prefix("s1:")
                .and_then(|key| key.split_once(':'))
                .filter(|(digest, _)| *digest == snapshot.as_str())
                .and_then(|(_, offset)| offset.parse::<usize>().ok())
                .filter(|offset| *offset <= rows.len());
            let Some(offset) = offset else {
                return Err(Box::new(busbar_kernel::admin::gate::admin_error_envelope_with(
                    410,
                    "invalid_request",
                    Some("cursor_expired"),
                    "the view changed or this cursor predates snapshot pagination; restart the view",
                    &busbar_contract::json::json!({ "oldest_available": encode(0) }),
                )));
            };
            offset
        }
    };
    let end = offset.saturating_add(window.limit);
    let next_cursor = (end < rows.len()).then(|| encode(end));
    Ok(Page {
        items: rows.into_iter().skip(offset).take(window.limit).collect(),
        next_cursor,
    })
}

/// The documented shapes of the four discovery reads (the generated OpenAPI document).
#[cfg(feature = "openapi-schema")]
pub(crate) mod doc {
    /// The `core/trust` component schemas (TRUST-ADMIN-PRODUCER-DESIGN r3 §3.3), generated from the
    /// Rust types the read surface serializes, under the names Describe and the views cite.
    pub(crate) const TRUST_COMPONENTS: [&str; 4] = [
        super::CORE_STATE_TRUST,
        "CoreView_trust_subjects",
        "CoreView_trust_items",
        "CoreView_trust_rulings",
    ];

    /// Register [`TRUST_COMPONENTS`] in `gen`'s definitions: each type's own definition, renamed.
    pub(crate) fn trust_components(gen: &mut schemars::SchemaGenerator) {
        use super::super::trust_inventory::{ItemRow, RulingViewRow, SubjectRow, TrustState};
        let generated = [
            ("TrustState", gen.subschema_for::<TrustState>()),
            ("SubjectRow", gen.subschema_for::<SubjectRow>()),
            ("ItemRow", gen.subschema_for::<ItemRow>()),
            ("RulingViewRow", gen.subschema_for::<RulingViewRow>()),
        ];
        for ((type_name, _), component) in generated.into_iter().zip(TRUST_COMPONENTS) {
            let definitions = gen.definitions_mut();
            let schema = definitions
                .remove(type_name)
                .expect("a struct's schema is registered as its own definition");
            definitions.insert(component.to_string(), schema);
        }
    }

    /// The parameter objects of `names`, as the generated document carries them.
    pub(crate) fn query<T: serde::de::DeserializeOwned>(names: &[&str]) -> Vec<T> {
        names
            .iter()
            .filter_map(|name| {
                if *name == "category" {
                    let parameter = busbar_contract::json::json!({
                        "name": "category",
                        "in": "query",
                        "required": false,
                        "schema": {"type": "string", "enum": super::CATEGORIES},
                        "description": "Only the kinds of this category."
                    });
                    let bytes = busbar_contract::json::to_vec(&parameter).ok()?;
                    return busbar_contract::json::parse_foreign(&bytes).ok();
                }
                let text = match *name {
                    "cursor" => r#"{"name":"cursor","in":"query","required":false,"schema":{"type":"string"},"description":"Opaque continuation cursor from `next_cursor`."}"#,
                    "limit" => r#"{"name":"limit","in":"query","required":false,"schema":{"type":"integer","minimum":1,"maximum":1000},"description":"Page size (default 200, max 1000)."}"#,
                    "from_ms" => r#"{"name":"from_ms","in":"query","required":false,"schema":{"type":"integer","minimum":0},"description":"Window start, Unix milliseconds."}"#,
                    "to_ms" => r#"{"name":"to_ms","in":"query","required":false,"schema":{"type":"integer","minimum":0},"description":"Window end, Unix milliseconds."}"#,
                    "step_s" => r#"{"name":"step_s","in":"query","required":false,"schema":{"type":"integer","minimum":0},"description":"Bucket width in seconds, one of the view's `step_options`."}"#,
                    "filter" => r#"{"name":"filter","in":"query","required":false,"schema":{"type":"string","pattern":"^[^:]+:.*$"},"description":"`<field>:<value>`, repeatable: an exact match on a dimension or id field."}"#,
                    _ => return None,
                };
                busbar_contract::json::parse_foreign(text.as_bytes()).ok()
            })
            .collect()
    }

    macro_rules! documented {
        ($name:ident, $schema:tt) => {
            pub(crate) struct $name;

            impl schemars::JsonSchema for $name {
                fn schema_name() -> std::borrow::Cow<'static, str> {
                    stringify!($name).into()
                }

                fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
                    schemars::json_schema!($schema)
                }
            }
        };
    }

    documented!(KindsPage, {
        "type": "object",
        "required": ["items", "next_cursor"],
        "properties": {
            "items": {"type": "array", "items": {
                "type": "object",
                "required": ["kind", "category", "display", "instance_count", "views", "record_attributes", "descriptors_uniform", "etag"],
                "properties": {
                    "kind": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,31}$"},
                    "category": {"enum": super::CATEGORIES},
                    "plane": {"type": "string", "description": "A plane kind only: the plane's registry key as declared, which `kind` folds to the kind grammar. Absent on any other kind"},
                    "root_term": {"type": "string", "description": "A plane kind only: the one root config term its image declared (its configuration section). Absent on any other kind"},
                    "grant_field": {"type": ["string", "null"], "description": "A plane kind only: the key member that grants it, `allowed_<root term>` (POST /keys, role bindings); null when the plane declares no kind a grant can name. Absent on any other kind"},
                    "served": {"type": "boolean", "description": "A plane kind only: whether the document writes its root term's section; a linked plane whose section is absent is listed but not opened. Absent on any other kind"},
                    "display": {"type": "object", "required": ["label", "plural", "description"], "properties": {"label": {"type": "string"}, "plural": {"type": "string"}, "description": {"type": "string"}}},
                    "instance_count": {"type": "integer", "minimum": 0},
                    "views": {"type": "array", "items": {"type": "object", "description": "A view descriptor"}},
                    "record_attributes": {"type": "object", "description": "JSON Schema of the facts a record of this kind carries"},
                    "descriptors_uniform": {"type": "boolean"},
                    "etag": {"type": "string"}
                }
            }},
            "next_cursor": {"type": ["string", "null"]}
        }
    });

    documented!(InstancesPage, {
        "type": "object",
        "required": ["items", "next_cursor"],
        "properties": {
            "items": {"type": "array", "items": {
                "type": "object",
                "required": ["id", "name", "plugin", "state", "labels", "etag"],
                "properties": {
                    "id": {"type": "string"},
                    "name": {"type": "string"},
                    "plugin": {"type": ["object", "null"], "properties": {"name": {"type": "string"}, "version": {"type": ["string", "null"]}, "publisher": {"type": ["string", "null"]}, "key_fingerprint": {"type": ["string", "null"]}}},
                    "state": {"type": "object", "required": ["status", "since", "reason"], "properties": {
                        "status": {"enum": ["ok", "degraded", "failed", "disabled", "starting"]},
                        "since": {"type": "integer", "minimum": 0},
                        "reason": {"type": ["object", "null"]}
                    }},
                    "labels": {"type": "object", "additionalProperties": {"type": "string"}},
                    "etag": {"type": "string"}
                }
            }},
            "next_cursor": {"type": ["string", "null"]}
        }
    });

    /// Describe's `runtime`: the members core writes for a plugin instance, `plane` declared.
    fn runtime_schema() -> busbar_contract::json::Value {
        let core_written = busbar_contract::json::json!({
            "description": "Core-written; null where it does not apply"
        });
        busbar_contract::json::json!({
            "type": ["object", "null"],
            "description": "Closed and core-written for a plugin instance: settings, watchdog, crossings, dispatch, open, records, scrub, plane (each null where it does not apply); null for a core instance",
            "properties": {
                "settings": core_written.clone(),
                "watchdog": core_written.clone(),
                "crossings": core_written.clone(),
                "dispatch": core_written.clone(),
                "open": core_written.clone(),
                "records": core_written.clone(),
                "scrub": core_written,
                "plane": {
                    "type": ["object", "null"],
                    "description": "A plane instance: what core holds about it; null on any other instance",
                    "required": ["facts", "routes", "data_routes", "last_refresh"],
                    "properties": {
                        "facts": plane_facts_schema(),
                        "routes": plane_routes_schema(),
                        "data_routes": plane_data_routes_schema(),
                        "last_refresh": {"type": ["object", "null"], "description": "Its last provider-catalog refresh report; null before one"}
                    }
                }
            }
        })
    }

    /// `runtime.plane.routes`: one row per admin route, as [`super::plane_routes`] serves it.
    fn plane_routes_schema() -> busbar_contract::json::Value {
        busbar_contract::json::json!({
            "type": "array",
            "description": "The ROUTE_ADMIN routes its seats mount: the route id, the path under the admin mount and the methods its mask admits",
            "items": {
                "type": "object",
                "required": ["route", "path", "methods"],
                "properties": {
                    "route": {"type": "integer", "minimum": 0},
                    "path": {"type": "string"},
                    "methods": {"type": "array", "items": {"type": "string"}}
                }
            }
        })
    }

    /// `runtime.plane.data_routes`: the rows [`super::plane_runtime`] serves (`declared_routes`).
    fn plane_data_routes_schema() -> busbar_contract::json::Value {
        busbar_contract::json::json!({
            "type": "array",
            "description": "The data and upgrade routes it declares for the data listeners: the route id, its surface, the methods it declares, its path pattern as declared and the auth classes it runs under; empty when no seat of the instance is served",
            "items": {
                "type": "object",
                "required": ["route", "surface", "methods", "path", "auth"],
                "properties": {
                    "route": {"type": "integer", "minimum": 0},
                    "surface": {"type": "string", "enum": ["data", "upgrade"]},
                    "methods": {"type": "array", "items": {"type": "string"}},
                    "path": {"type": "string"},
                    "auth": {"type": "array", "items": {"type": "string"}}
                }
            }
        })
    }

    /// `runtime.plane.facts`: the plane's declaration, as [`super::plane_facts`] serves it.
    fn plane_facts_schema() -> busbar_contract::json::Value {
        let words = busbar_contract::json::json!({"type": "array", "items": {"type": "string"}});
        busbar_contract::json::json!({
            "type": "object",
            "description": "The plane's declaration",
            "properties": {
                "plane": {"type": "string", "description": "Its registry key"},
                "fallback": {"type": "boolean", "description": "Whether the unqualified 1.5.5 lanes are its"},
                "config_section": {"type": "string", "description": "The configuration section it declares"},
                "root_term": {"type": "string", "description": "Its one root config term (the section it declares)"},
                "owned_config_sections": words.clone(),
                "scope_kinds": {"type": "array", "items": {"type": "string"}, "description": "The kinds its grant (`allowed_<root term>`) reaches"},
                "subject_noun": {"type": "string"},
                "admin_noun": {"type": "string"},
                "audit_kind": {"type": "string"},
                "signing": {"type": "boolean", "description": "Whether it signs with a domain of its own"},
                "billable_classes": {"type": "array", "items": {
                    "type": "object", "required": ["class", "family"],
                    "properties": {"class": {"type": "string"}, "family": {"type": "string"}}
                }},
                "unit_sums": {"type": "array", "description": "The sums it declared over its own classes, in declared order: each a unit named by `name`, counting its member `classes` together", "items": {
                    "type": "object", "required": ["name", "classes"],
                    "properties": {"name": {"type": "string"}, "classes": words.clone()}
                }},
                "units": {"type": "array", "items": {"type": "string"}, "description": "Every name a rate card, a limit and a budget accept for it: its classes that are not fee units, then its sums"},
                "fee_units": words.clone(),
                "metric_families": {"type": "array", "items": {
                    "type": "object", "required": ["name", "kind", "label_keys"],
                    "properties": {"name": {"type": "string"}, "kind": {"type": "string"}, "label_keys": words.clone()}
                }},
                "served_op_classes": {"type": "array", "items": {
                    "type": "object", "required": ["op", "name"],
                    "properties": {"op": {"type": "string"}, "name": {"type": "string"}}
                }},
                "record_kinds": words
            }
        })
    }

    /// Describe's `health`: one row per check core holds.
    fn health_schema() -> busbar_contract::json::Value {
        busbar_contract::json::json!({"type": "array", "items": {
            "type": "object",
            "required": ["check", "status", "observed_at", "detail", "text", "plugin_diag"],
            "properties": {
                "check": {"type": "string", "description": "What was checked"},
                "status": {"type": "string", "description": "`ok` or `failed`"},
                "observed_at": {"type": "integer", "minimum": 0, "description": "When it was observed, Unix seconds"},
                "detail": {"description": "What core read"},
                "text": {"description": "The plugin's own words; null when it gave none"},
                "plugin_diag": {"description": "The plugin's diagnostic; null when it gave none"}
            }
        }})
    }

    documented!(Describe, {
        "type": "object",
        "required": ["id", "name", "plugin", "labels", "etag", "config", "config_schema", "state", "state_schema", "runtime", "health", "links", "views", "actions", "management"],
        "properties": {
            "id": {"type": "string"},
            "name": {"type": "string"},
            "plugin": {"type": ["object", "null"]},
            "labels": {"type": "object", "additionalProperties": {"type": "string"}},
            "etag": {"type": "string"},
            "config": {"description": "The instance's configuration under the secret rule: a secret position is {set, secret_ref}"},
            "config_schema": {"type": ["object", "null"]},
            "state": {"description": "The instance's own state answer; null before it has one"},
            "state_schema": {"type": ["object", "null"]},
            "runtime": runtime_schema(),
            "provider_protocols": {"type": "array", "items": {"type": "string"}, "description": "A plane instance only: the words a provider entry's `protocol` names this plane by, as the plane's image states them (its protocol words, in describe order), each once; empty when it states none. A word two planes state is listed on both. Absent on any other instance"},
            "provider_schema": {"type": "object", "additionalProperties": true, "description": "The JSON schema the running plane image declares for its keys in a provider entry. Omitted when the instance has no such declaration."},
            "health": health_schema(),
            "links": {"type": "array", "items": {"type": "object", "required": ["kind", "id"], "properties": {"kind": {"type": "string"}, "id": {"type": "string"}}}},
            "views": {"type": "array", "items": {"type": "object"}},
            "actions": {"type": "array", "maxItems": 1, "items": super::super::instance_settings::action_schema()},
            "management": super::super::instance_settings::management_schema()
        }
    });

    documented!(ViewPage, {
        "type": "object",
        "required": ["fields", "rows", "next_cursor", "as_of"],
        "properties": {
            "fields": {"type": "array", "items": {"type": "object"}},
            "rows": {"type": "array", "items": {"type": "array"}},
            "next_cursor": {"type": ["string", "null"]},
            "as_of": {"type": "integer", "minimum": 0, "description": "Unix milliseconds"}
        }
    });
}

#[cfg(test)]
#[path = "tests/kinds_tests.rs"]
mod tests;
