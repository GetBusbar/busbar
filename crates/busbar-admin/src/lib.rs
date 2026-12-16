// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc3: the admin listener and the built-in token issuer (budget 5,000). RC3-DESIGN §1.1 lists its modules; each arrives with the milestone that proves it (§4.1).
//!
//! [`Admin`] is the admin listener's [`Exchange`]: the process probes as the data listener answers them, then
//! every `/api/v1/admin` call passes the admin chain (`auth.admin_auth`, walked by the engine's authenticate
//! step: an operator auth plugin, or a key holding an admin grant; anything else is rc1's 401
//! envelope with its `Bearer` challenge) and is served from the route table, or told rc1's 404 envelope. Any
//! other path is the core 404. A refusal is rc1's envelope: the catalog code beside the error object, its reason
//! and message.

#![forbid(unsafe_code)]

mod budget;
mod control;
mod groups;
pub mod issuer;
mod keys;
mod planes;
mod rates;
mod reads;
mod streams;
mod trust;
mod usage;
mod versions;

use busbar_config::load::DocExt as _;
use std::borrow::Cow;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use busbar_config::Settled;
use busbar_engine::pipeline::whole;
use busbar_engine::{Chain, Link, Node, Outcome, Principal, Serving};
use busbar_errors::quote;
use busbar_host::carriers::{Exchange, Request, Respond};
use busbar_host::kinds::{method_and_target, Auth};
use busbar_host::Image;
use busbar_plugin_sdk::records::{tag as g, Records};
use busbar_plugin_sdk::yaml::{self, prelude::*};

pub use control::load_persisted_config_overlay;
pub use reads::{blocked_hosts, METADATA};

use groups::Groups;

/// The admin API document `GET /api/v1/admin/openapi.json` serves, byte for byte (rc1 embeds the same file).
const OPENAPI: &str = include_str!("../../../dist/default/openapi.json");
/// Where the admin API is mounted.
const MOUNT: &str = "/api/v1/admin";
/// rc1's `ADMIN_API_REVISION`.
const API_REVISION: u32 = 1;
/// The challenge of the admin listener's 401.
const CHALLENGE: &[u8] = b"Bearer";
/// rc1's deployment id before a Store names one: the config ETag's first half.
const NO_DEPLOYMENT: &str = "dep_00000000000000000000000000000000";

const JSON: &[u8] = b"application/json";
const TEXT: &[u8] = b"text/plain; charset=utf-8";

/// One answer of the admin API: its status and body, or a refusal's reason and message (the envelope is written
/// with the request id), and the config ETag it states.
#[derive(Debug)]
pub(crate) struct Answer {
    status: u16,
    body: Cow<'static, str>,
    refusal: Option<(&'static str, String)>,
    etag: Option<Box<str>>,
    /// A long-lived event stream served in place of a body.
    stream: Option<Box<streams::Feed>>,
    /// Fields the answer states beside its own (a trust ruling's effect, a replay's mark).
    fields: Vec<(&'static str, String)>,
}

impl Answer {
    /// `status` with `body` (a refusal status with an empty body: rc1's default reason and message for it).
    pub(crate) fn new(status: u16, body: impl Into<Cow<'static, str>>) -> Self {
        Self {
            status,
            body: body.into(),
            refusal: None,
            etag: None,
            stream: None,
            fields: Vec::new(),
        }
    }

    /// The event stream `feed`, served once the caller is admitted.
    pub(crate) fn streamed(feed: streams::Feed) -> Self {
        Self {
            stream: Some(Box::new(feed)),
            ..Self::new(200, "")
        }
    }

    /// This answer stating the field `name: value`.
    pub(crate) fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.fields.push((name, value.into()));
        self
    }

    /// A refusal: `status`, rc1's `reason` and `message`.
    pub(crate) fn refuse(status: u16, reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            refusal: Some((reason, message.into())),
            ..Self::new(status, "")
        }
    }

    /// A refusal carrying a JSON object `details` payload inside `error.details`.
    pub(crate) fn refuse_details(
        status: u16,
        reason: &'static str,
        message: impl Into<String>,
        details: String,
    ) -> Self {
        Self {
            refusal: Some((reason, message.into())),
            ..Self::new(status, details)
        }
    }

    pub(crate) fn bad(reason: &'static str, message: impl Into<String>) -> Self {
        Self::refuse(400, reason, message)
    }

    pub(crate) fn unknown(message: impl Into<String>) -> Self {
        Self::refuse(404, "unknown_resource", message)
    }

    pub(crate) fn page(items: &[String]) -> Self {
        Self::new(
            200,
            format!(r#"{{"items":[{}],"next_cursor":null}}"#, items.join(",")),
        )
    }

    pub(crate) fn conflict(reason: &'static str, message: impl Into<String>) -> Self {
        Self::refuse(409, reason, message)
    }

    /// This answer stating `etag`.
    pub(crate) fn tagged(mut self, etag: String) -> Self {
        self.etag = Some(etag.into_boxed_str());
        self
    }
}

pub(crate) fn rlock<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn wlock<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn lock_of<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn chain_verifiers(chain: &Chain) -> Vec<Verifier> {
    chain
        .0
        .iter()
        .filter_map(|link| match link {
            Link::Plugin {
                name,
                auth,
                operator,
            } => Some(Verifier {
                name: name.clone(),
                auth: Arc::clone(auth),
                operator: *operator,
            }),
            _ => None,
        })
        .collect()
}

/// Who the admin chain says the caller is.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Who {
    /// `key:<id>` for a key, else the subject the plugin named (`admin` for the operator token).
    principal: String,
    /// `operator`, `key` or `identity_provider`.
    kind: &'static str,
    /// The key id, or the provider's name.
    id: String,
    /// `full` or `read-only`.
    scope: String,
    /// Verb allow-list when restricted (`admin.verbs`); `None` allows all verbs of `scope`.
    verbs: Option<Vec<String>>,
}

impl Who {
    /// Whether this principal is permitted to call `(method, route)`.
    fn permits(&self, method: &str, route: &str) -> bool {
        let Some(verbs) = &self.verbs else {
            return true;
        };
        let read = matches!(method, "GET" | "HEAD");
        let needed = match route {
            "/whoami" | "/openapi.json" if read => None,
            "/info" | "/plugins" if read => Some("get_info"),
            "/config" | "/config/versions" | "/config/diff" | "/config/settings" if read => {
                Some("get_config")
            }
            r if read && r.starts_with("/config/versions/") => Some("get_config"),
            "/audit"
            | "/audit/stream"
            | "/audit/range"
            | "/audit/head"
            | "/audit/keys"
            | "/verify"
            | "/ledger/checkpoints"
                if read =>
            {
                Some("get_audit")
            }
            "/records" | "/records/stream" if read => Some("get_records"),
            "/usage" if read => Some("get_usage"),
            "/keys" if read => Some("get_keys"),
            "/keys" if method == "POST" => Some("post_keys"),
            "/groups" if read => Some("get_groups"),
            "/kinds" if read => Some("get_kinds"),
            r if read && r.starts_with("/kinds/") => Some("get_kinds"),
            "/hooks" if read => Some("get_hooks"),
            r if read && r.starts_with("/hooks/") => Some("get_hooks"),
            "/trust" if read => Some("get_trust"),
            "/metrics" | "/metrics/hooks" if read => Some("get_metrics"),
            "/admin-auth" | "/auth" if read => Some("get_admin_auth"),
            _ => Some(""),
        };
        needed.is_none_or(|verb| !verb.is_empty() && verbs.iter().any(|held| held == verb))
    }
    /// The caller the admin chain verified, when it may use the admin API: an operator credential holds full scope;
    /// a non-operator identity provider is governed by `role_bindings.<idp>.<role>.admin_scope` capped by
    /// `identity-providers.<idp>.max_admin_scope` (refused if no binding grants an `admin_scope`); a key requires
    /// an admin grant.
    fn of(outcome: Outcome, keys: &busbar_engine::Keys, live: &Live) -> Option<Self> {
        match outcome {
            Outcome::Verified(Principal::Identity {
                provider,
                subject,
                operator,
                roles,
                ..
            }) => {
                let scope = if operator {
                    "full".to_owned()
                } else {
                    let ceiling = live
                        .idp_max_scope
                        .iter()
                        .find(|(p, _)| *p == provider)
                        .map_or("read-only", |(_, s)| s.as_str());
                    let mut granted: Option<&str> = None;
                    for (m, r, s) in &live.admin_bindings {
                        if *m == provider && (r == "*" || roles.iter().any(|held| held == r)) {
                            if s == "full" {
                                granted = Some("full");
                            } else if granted.is_none() && s == "read-only" {
                                granted = Some("read-only");
                            }
                        }
                    }
                    match granted? {
                        "full" if ceiling == "full" => "full".to_owned(),
                        _ => "read-only".to_owned(),
                    }
                };
                Some(Self {
                    principal: subject,
                    kind: if operator {
                        "operator"
                    } else {
                        "identity_provider"
                    },
                    id: provider,
                    scope,
                    verbs: None,
                })
            }
            Outcome::Verified(Principal::Key {
                id,
                admin: Some(scope),
                ..
            }) => {
                let key = keys.get(&id)?;
                if key.audience.is_some() {
                    return None;
                }
                Some(Self {
                    principal: format!("key:{id}"),
                    kind: "key",
                    verbs: key.admin_verbs,
                    id,
                    scope,
                })
            }
            _ => None,
        }
    }

    /// `GET /whoami`: the principal, its credential and its scope.
    fn view(&self, require_if_match: bool) -> String {
        let (id, provider) = match self.kind {
            "key" => (quote(&self.id), "null".to_owned()),
            "operator" => ("null".to_owned(), quote(&self.id)),
            _ => (quote(&self.principal), quote(&self.id)),
        };
        let verbs_all = self.verbs.is_none();
        format!(
            r#"{{"principal":{},"credential":{{"kind":{},"id":{id},"provider":{provider},"expires_at":null}},"scope":{},"verbs_all":{verbs_all},"require_if_match":{require_if_match}}}"#,
            quote(&self.principal),
            quote(self.kind),
            quote(&self.scope),
        )
    }
}

/// An auth plugin instance the admin chain was opened with: its chain name, the instance, and whether it is the
/// operator credential. `PUT /admin-auth` composes a new chain from these and the built-in `keys`.
#[derive(Debug)]
struct Verifier {
    name: String,
    auth: Arc<Auth>,
    operator: bool,
}

/// One opened instance `GET /kinds/{kind}/instances` lists: its kind, id, and the image it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Instance {
    kind: &'static str,
    id: String,
    plugin: String,
    version: String,
}

/// One admitted plugin entry for `GET /info` (`build.plugins_loaded`) and `GET /plugins`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoadedPlugin {
    pub(crate) file: String,
    pub(crate) name: String,
    pub(crate) kind: &'static str,
    pub(crate) version: String,
}

impl LoadedPlugin {
    pub(crate) fn json(&self) -> String {
        format!(
            r#"{{"file":{},"name":{},"kind":{},"version":{},"archive_sha256":null}}"#,
            quote(&self.file),
            quote(&self.name),
            quote(self.kind),
            quote(&self.version),
        )
    }
}

/// An apply's or reload's next generation, judged, opened and compiled as boot does: the plane servings, or every
/// refusal.
pub type Rebuild =
    dyn Fn(&Settled) -> Result<(Vec<Serving>, Chain, Chain), Vec<String>> + Send + Sync;

/// The core's [`Rebuild`], when this node can publish a changed configuration.
struct Rebuilder(Box<Rebuild>);

impl std::fmt::Debug for Rebuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Rebuilder")
    }
}

/// The configuration in force: its text, its provider library and `GET /config`'s members (an apply or reload
/// replaces it whole).
#[derive(Debug, Default)]
struct Live {
    source: busbar_config::Source,
    providers: Vec<busbar_config::Provider>,
    configured: String,
    telemetry_disabled: bool,
    require_if_match: bool,
    admin_bindings: Vec<(String, String, String)>,
    idp_max_scope: Vec<(String, String)>,
}

impl Live {
    fn from_settled(settled: &Settled) -> Self {
        let admin_bindings = settled
            .bindings()
            .into_iter()
            .filter_map(|b| b.admin_scope.map(|s| (b.member, b.role, s)))
            .collect();
        Self {
            source: settled.source.clone(),
            providers: settled.providers.clone(),
            configured: configured(settled),
            telemetry_disabled: !settled.telemetry_enabled(),
            require_if_match: settled.require_if_match(),
            admin_bindings,
            idp_max_scope: settled.admin_idp_max_scopes(),
        }
    }
}

/// The admin listener's side of a request.
#[derive(Debug)]
pub struct Admin {
    node: Arc<Node>,
    /// The admin chain in force (`auth.admin_auth`, opened; `PUT /admin-auth` replaces it).
    chain: RwLock<Arc<Chain>>,
    /// Serializes `admin_auth` overlay persistence + live chain swap across `PUT /admin-auth` and root clear.
    admin_auth_lock: tokio::sync::Mutex<()>,
    /// Serializes `If-Match` precondition checks with `PATCH`/`DELETE` `/keys/{id}` mutations.
    key_write_lock: std::sync::Mutex<()>,
    /// The admin chain booted from config.yaml (restored by `DELETE /overlay/root`, updated by `/config/reload`).
    boot_chain: RwLock<Arc<Chain>>,
    /// The initial config.yaml source text (restored by `DELETE /overlay/{root,hooks}`).
    boot_source: String,
    /// The provider catalog text currently serving (from overlay or disk).
    live_providers: RwLock<String>,
    /// Every auth plugin instance the live admin chain holds (refreshed on apply/reload).
    verifiers: RwLock<Vec<Verifier>>,
    /// The groups, and the configuration generation.
    groups: Groups,
    /// The configuration in force, and the provider library's file.
    live: RwLock<Live>,
    providers_path: PathBuf,
    /// How an apply or reload builds the next generation (none: a changed configuration is refused).
    rebuild: Option<Rebuilder>,
    /// The files `POST /config/reload` reads: the config path and the `--providers` override.
    files: Option<(PathBuf, Option<String>)>,
    instances: Vec<Instance>,
    /// Every linked plane kind the admin discovery lists.
    planes: Vec<planes::PlaneKind>,
    release: &'static str,
    config_only: bool,
    /// Whether `config.locked: true` was configured: refuses config-mutating admin calls (400).
    locked: bool,
    /// Live root settings mutable via `PUT /config/settings` (`security.blocked_metadata_hosts`, etc.).
    root_config: RwLock<Value>,
    /// Live runtime hooks registry (`POST/GET/PUT/PATCH/DELETE /hooks...`).
    hooks_store: RwLock<Vec<(String, Value)>>,
    started_at_ms: u64,
    incarnation: Option<String>,
    node_id: Option<String>,
    /// Linked/admitted auth module names (`keys` + linked auth plugins).
    auth_modules: Vec<String>,
    /// Linked/admitted hook plugin names (`InfoView.build.hook_plugins`).
    pub(crate) hook_plugins: Vec<String>,
    /// Dynamically loaded plugins (`InfoView.build.plugins_loaded` and `GET /plugins`).
    pub(crate) loaded_plugins: Vec<LoadedPlugin>,
    /// The grant fields a key may state: `allowed_<root term>` of each linked plane, the term as it declares it.
    /// The configuration history (`GET /config/versions`, `POST /config/rollback`).
    versions: versions::Versions,
    grants: Vec<String>,
    /// The issued credential kinds the linked auth plugins declare, and the shape each is drawn in (a mint's
    /// `issue`).
    shapes: Vec<(
        String,
        busbar_plugin_sdk::host_side::codec::auth::IssuedShape,
    )>,
    /// The issuer, whose consent page the operator answers here.
    issuer: Option<Arc<issuer::Issuer>>,
    /// Mounted `KindCode::Export` pull scopes (`/metrics`, `/metrics/hooks`).
    exports: Option<Arc<busbar_engine::export::ExportHub>>,
    /// Retired operator auth header from `[package.metadata.busbar.operator-auth] retired_header`.
    retired_header: Option<&'static str>,
    /// rc1's admin mutation budget, per principal and class.
    budget: budget::Budget,
    next_id: AtomicU64,
}

impl Admin {
    /// The admin side of `node`, for the config that settled as `settled`, authenticating by `chain` (the admin
    /// chain, opened).
    pub fn new(
        node: Arc<Node>,
        chain: Chain,
        settled: &Settled,
        release: &'static str,
        config_only: bool,
    ) -> Self {
        let started_at_ms = now_ms();
        let incarnation = busbar_crypto::random::<16>().ok().map(|bytes| hex(&bytes));
        let verifiers = chain_verifiers(&chain);
        let parsed_doc = yaml::from_str::<Value>(&settled.source.0).unwrap_or(Value::Null);
        let locked = parsed_doc.at_bool("config", "locked") == Some(true);
        let (init_settings, init_hooks) = control::overlay_caches(&parsed_doc, &["security"]);
        // The boot's generation is version 0 of the history, capturing initial hooks.
        let history = versions::Versions::default();
        history.record_with(
            0,
            "system",
            "boot",
            init_hooks.clone(),
            control::global_hooks_of(&settled.source.0),
        );
        let node_id = settled.node_id().or_else(|| {
            busbar_crypto::random::<8>()
                .ok()
                .map(|b| format!("node_{}", hex(&b)))
        });
        let initial_chain = Arc::new(chain);
        let active_chain = control::load_persisted_admin_auth(&node, &verifiers)
            .map(Arc::new)
            .unwrap_or_else(|| Arc::clone(&initial_chain));
        Self {
            node,
            chain: RwLock::new(active_chain),
            admin_auth_lock: tokio::sync::Mutex::new(()),
            key_write_lock: std::sync::Mutex::new(()),
            boot_chain: RwLock::new(initial_chain),
            boot_source: settled.source.0.clone(),
            live_providers: RwLock::new(
                std::fs::read_to_string(&settled.providers_path).unwrap_or_default(),
            ),
            verifiers: RwLock::new(verifiers),
            groups: Groups::from_config(&settled.source.0),
            live: RwLock::new(Live::from_settled(settled)),
            providers_path: settled.providers_path.clone(),
            rebuild: None,
            files: None,
            instances: Vec::new(),
            planes: Vec::new(),
            release,
            config_only,
            locked,
            root_config: RwLock::new(init_settings),
            hooks_store: RwLock::new(init_hooks),
            started_at_ms,
            incarnation,
            node_id,
            auth_modules: vec!["keys".to_owned()],
            hook_plugins: Vec::new(),
            loaded_plugins: Vec::new(),
            grants: Vec::new(),
            shapes: Vec::new(),
            versions: history,
            issuer: None,
            exports: None,
            retired_header: None,
            budget: budget::Budget::default(),
            next_id: AtomicU64::new(1),
        }
    }

    /// Preserves the disk config source (deriving `locked` from disk, never an overlay) and live overlay catalog.
    #[must_use]
    pub fn with_boot_source(mut self, source: String, live_providers: Option<String>) -> Self {
        self.locked = yaml::from_str::<Value>(&source)
            .ok()
            .and_then(|d| d.get("config")?.get("locked")?.as_bool())
            == Some(true);
        self.boot_source = source;
        if let Some(p) = live_providers {
            *wlock(&self.live_providers) = p;
        }
        self
    }

    /// This admin side listing the instances of the linked `images` (rc1: every linked transport image is an opened
    /// instance named by its identity; the `store:` section is the one store instance, its plugin the linked image
    /// its module names).
    #[must_use]
    pub fn with_images(mut self, images: &[Image]) -> Self {
        let instances = control::instances(images, &self.live().source.0);
        self.instances = instances;
        self.planes = planes::kinds_of(images);
        self.grants = images
            .iter()
            .filter(|image| image.is_plane())
            .filter_map(|image| image.declared().term)
            .map(|term| format!("allowed_{term}"))
            .collect();
        self.shapes = images
            .iter()
            .filter(|i| i.kind == busbar_plugin_sdk::ffi::KindCode::Auth)
            .filter_map(|i| {
                let d = i.describe().ok()?;
                busbar_plugin_sdk::host_side::codec::auth::decode_issued_shape(Records::new(&d))
                    .ok()
                    .flatten()
                    .map(|(k, s)| (k.into_string(), s))
            })
            .collect();
        let mut auth_mods = vec!["keys".to_owned()];
        for i in images
            .iter()
            .filter(|i| i.kind == busbar_plugin_sdk::ffi::KindCode::Auth)
        {
            let name = i.alias.to_string();
            if !auth_mods.iter().any(|m| m == &name) {
                auth_mods.push(name);
            }
        }
        self.auth_modules = auth_mods;
        let mut hooks: Vec<String> = images
            .iter()
            .filter(|i| i.kind == busbar_plugin_sdk::ffi::KindCode::Hook)
            .map(|i| i.name.clone())
            .collect();
        hooks.sort();
        hooks.dedup();
        self.hook_plugins = hooks;
        let mut loaded: Vec<LoadedPlugin> = images
            .iter()
            .filter(|i| !i.bundled)
            .map(|i| LoadedPlugin {
                file: i.alias.to_string(),
                name: i.name.clone(),
                kind: busbar_host::image::kind_str(i.kind),
                version: i.version.clone(),
            })
            .collect();
        loaded.sort_by(|a, b| a.file.cmp(&b.file));
        self.loaded_plugins = loaded;
        self
    }

    /// This admin side serving `issuer`'s consent page to the operator.
    #[must_use]
    pub fn issuing(mut self, issuer: Option<Arc<issuer::Issuer>>) -> Self {
        self.issuer = issuer;
        self
    }

    /// Records the distribution's retired operator auth header (`[package.metadata.busbar.operator-auth]`).
    #[must_use]
    pub fn with_retired_header(mut self, header: Option<&'static str>) -> Self {
        self.retired_header = header;
        self
    }

    /// This admin side serving mounted `KindCode::Export` pull scopes (`/metrics`, `/metrics/hooks`).
    #[must_use]
    pub fn exporting(mut self, exports: Arc<busbar_engine::export::ExportHub>) -> Self {
        self.exports = Some(exports);
        self
    }

    /// This admin side reloading from `config` (and `providers`, the `--providers` override) on `POST
    /// /config/reload`.
    #[must_use]
    pub fn reloading(mut self, config: PathBuf, providers: Option<String>) -> Self {
        self.files = Some((config, providers));
        self
    }

    /// This admin side publishing a changed configuration on `POST /config/apply` and `/config/reload` through
    /// `rebuild` (boot's own judging, opening and compiling).
    #[must_use]
    pub fn rebuilding(
        mut self,
        rebuild: impl Fn(&Settled) -> Result<(Vec<Serving>, Chain, Chain), Vec<String>>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        self.rebuild = Some(Rebuilder(Box::new(rebuild)));
        self
    }

    /// The configuration in force.
    fn live(&self) -> std::sync::RwLockReadGuard<'_, Live> {
        rlock(&self.live)
    }

    /// The admin chain in force.
    fn chain(&self) -> Arc<Chain> {
        Arc::clone(&rlock(&self.chain))
    }

    #[cfg(test)]
    fn route(&self, who: &Who, method: &str, route: &str, request: &Request) -> Answer {
        busbar_host::rt::current_thread()
            .expect("test rt")
            .block_on(self.route_async(who, method, route, request))
    }

    /// Who the admin chain says the caller of `head` is, when it may use the admin API.
    #[cfg(test)]
    fn who(&self, head: Records<'_>) -> Option<Who> {
        self.who_with(head, "", &[])
    }

    /// Who the admin chain says the caller of `request` is, threading live peer IP and mTLS leaf cert.
    fn who_req(&self, request: &Request) -> Option<Who> {
        let peer_text = request.peer.map(|ip| ip.to_string()).unwrap_or_default();
        let peer_cert = request.tls_peer_cert.as_deref().unwrap_or(&[]);
        self.who_with(Records::new(&request.head), &peer_text, peer_cert)
    }

    fn who_with(&self, head: Records<'_>, peer: &str, tls_peer_cert: &[u8]) -> Option<Who> {
        let outcome =
            self.chain()
                .authenticate_with_peer(head, &[], peer, tls_peer_cert, self.node.keys());
        // An identity's replay claim (its verdict's REPLAY) is won once, as rc1's admin door claims it: a replayed
        // admin request is no caller. The admin chain's claims are kept apart from the data chain's.
        if let Outcome::Verified(Principal::Identity {
            provider,
            replay: Some((key, ttl)),
            ..
        }) = &outcome
        {
            let scope = format!("admin:{provider}");
            if self.node.keys().claim_replay(&scope, key, *ttl) != Some(true) {
                return None;
            }
        }
        Who::of(outcome, self.node.keys(), &self.live())
    }

    /// Audits a rejected non-read key route attempt (`key.create`, `key.update`, `key.delete`, `key.rotate`, `key.revoke`).
    /// Applied mutations commit their audit row atomically inside `Keys` in the same store transaction.
    fn audit_key_rejected(&self, who: &Who, method: &str, route: &str) {
        let (act, res) = match (
            method,
            route.strip_prefix("/keys/").map(|r| (r, r.split_once('/'))),
        ) {
            ("POST", None) if route == "/keys" => ("key.create", "key".to_owned()),
            ("PATCH", Some((r, None))) => ("key.update", format!("key:{r}")),
            ("DELETE", Some((r, None))) => ("key.delete", format!("key:{r}")),
            ("POST", Some((_, Some((id, "rotate"))))) => ("key.rotate", format!("key:{id}")),
            ("POST", Some((_, Some((id, "revoke"))))) => ("key.revoke", format!("key:{id}")),
            (_, Some((r, _))) => ("key.mutate", format!("key:{r}")),
            _ => ("key.mutate", "key".to_owned()),
        };
        if let Err(why) = self
            .node
            .ledger()
            .try_admin(act, &res, "rejected", &who.principal)
        {
            eprintln!("ERROR busbar: audit persist failed action={act} resource={res} error={why}");
        }
    }

    fn denied(&self, who: &Who, method: &str, route: &str) -> Option<Answer> {
        let forbidden = (!matches!(method, "GET" | "HEAD") && who.scope != "full")
            || !who.permits(method, route);
        if !forbidden {
            return None;
        }
        if is_key_mutation(method, route)
            && self
                .budget
                .check(&who.principal, budget::Class::Forbidden, now_secs())
                == (budget::Check::Denied { first: true })
        {
            self.audit_key_rejected(who, method, route);
        }
        Some(Answer::refuse(
            403,
            "forbidden",
            "admin credential does not hold the required permission",
        ))
    }

    /// The engine's ledger judges the group tree in force: taken again after a write published a generation.
    fn meter_groups(&self) {
        let (generation, ledger) = (self.groups.generation(), self.node.ledger());
        if ledger.generation() != generation {
            let (groups, frozen) = self.groups.metered();
            ledger.govern(generation, groups, frozen);
        }
    }

    /// The config ETag of the generation in force (rc1's `"<deployment_id>.<config_generation>"`).
    fn etag(&self) -> String {
        let dep = busbar_host::deployment_id().unwrap_or_else(|| NO_DEPLOYMENT.to_owned());
        format!("\"{dep}.{}\"", self.groups.generation())
    }

    fn config_digest(&self) -> String {
        hex(&busbar_crypto::sha256(self.live().source.0.as_bytes()))
    }

    /// rc1's `If-Match` precondition on a config write: absent or `*` passes; anything but the quoted config ETag in
    /// force is refused.
    fn precondition(&self, head: Records<'_>) -> Result<(), Answer> {
        check_etag(
            header(head, "if-match"),
            self.live().require_if_match,
            "config",
            || Some(self.etag()),
        )
    }

    /// `GET /info`: live `InfoView` with real deployment/node identity, Ed25519 engine identity proof,
    /// config digest, build surface, and readiness invariant (`ready == reasons.is_empty()`).
    fn info(&self) -> String {
        let reasons = self.node.readiness_reasons();
        let ready = reasons.is_empty();
        let reasons_json: Vec<String> = reasons.into_iter().map(quote).collect();
        let dep = busbar_host::deployment_id();
        let digest = self.config_digest();
        let observed_at_ms = now_ms();
        let identity_json = self
            .incarnation
            .as_deref()
            .and_then(|inc| {
                self.node.keys().engine_identity_proof(
                    dep.as_deref().unwrap_or(""),
                    self.node_id.as_deref().unwrap_or(""),
                    inc,
                    observed_at_ms,
                )
            })
            .map_or_else(
                || "null".to_owned(),
                |(identity, pk, sig)| {
                    format!(
                        r#"{{"identity":{},"public_key":{},"observed_at_ms":{observed_at_ms},"signature":{}}}"#,
                        quote(&identity),
                        quote(&pk),
                        quote(&sig),
                    )
                },
            );
        let opt_q = |s: Option<&str>| s.map_or_else(|| "null".to_owned(), quote);
        let q_join = |xs: &[String]| xs.iter().map(|s| quote(s)).collect::<Vec<_>>().join(",");
        let loaded: Vec<String> = self.loaded_plugins.iter().map(LoadedPlugin::json).collect();
        let mut body = String::with_capacity(1024);
        let _ = write!(
            body,
            r#"{{"version":{},"api_revision":{API_REVISION},"deployment_id":{},"node_id":{},"engine_identity":{identity_json},"build":{{"arch":{},"auth_modules":[{}],"hook_plugins":[{}],"plugins_loaded":[{}],"weighted_floor":true}},"incarnation":{},"started_at_ms":{},"config_generation":{},"config_digest":{},"warnings":["#,
            quote(self.release),
            opt_q(dep.as_deref()),
            opt_q(self.node_id.as_deref()),
            quote(std::env::consts::ARCH),
            q_join(&self.auth_modules),
            q_join(&self.hook_plugins),
            loaded.join(","),
            opt_q(self.incarnation.as_deref()),
            self.started_at_ms,
            self.groups.generation(),
            quote(&digest),
        );
        if self.config_only {
            let _ = write!(
                body,
                r#"{{"code":"overlay_ignored","message":"booted with --config-only: the persisted config overlay was not merged; a later reload or apply re-merges it","since_ms":{}}}"#,
                self.started_at_ms
            );
        }
        let _ = write!(
            body,
            r#"],"readiness":{{"ready":{ready},"reasons":[{}]}},"crypto":{{"validated_mode":{},"validation":{}}}}}"#,
            reasons_json.join(","),
            busbar_crypto::VALIDATED_MODE,
            busbar_crypto::VALIDATION.map_or_else(|| "null".to_owned(), quote),
        );
        body
    }

    /// `GET /config`: the effective configuration this core runs.
    fn config(&self) -> String {
        let digest = self.config_digest();
        format!(
            r#"{{"version":1,"config_generation":{},"config_digest":{},{}}}"#,
            self.groups.generation(),
            quote(&digest),
            self.live().configured
        )
    }

    /// `POST /auth/cache/flush`: flushes auth caches (replay window + key store snapshot) and reports outcome.
    fn flush_auth_cache(&self, body: &[u8]) -> Answer {
        let module = if body.is_empty() {
            None
        } else {
            let Some(doc) = object(body) else {
                return Answer::bad("malformed_body", "expected a JSON object");
            };
            match doc.get("module") {
                None => None,
                Some(v) if v.is_null() => None,
                Some(v) => match v.as_str() {
                    Some(m) => Some(m.to_owned()),
                    None => {
                        return Answer::bad("malformed_body", "`module` must be a string or null")
                    }
                },
            }
        };
        self.node.keys().flush_caches();
        Answer::new(
            200,
            format!(
                r#"{{"flushed":true,"module":{}}}"#,
                module.as_deref().map_or_else(|| "null".to_owned(), quote)
            ),
        )
    }

    /// `POST /restart`: drains the node and signals graceful exit when `confirm: true` or a supervisor is detected.
    fn restart(&self, body: &[u8]) -> Answer {
        let mut confirm = false;
        if !body.is_empty() {
            let Some(doc) = object(body) else {
                return Answer::bad("malformed_body", "expected a JSON object");
            };
            for (k, v) in doc.as_mapping().into_iter().flatten() {
                match k.as_str().unwrap_or_default() {
                    "confirm" => match v.as_bool() {
                        Some(b) => confirm = b,
                        None => {
                            return Answer::bad("malformed_body", "`confirm` must be a boolean")
                        }
                    },
                    other => {
                        return Answer::bad(
                            "malformed_body",
                            format!("unknown field `{other}`, expected `confirm`"),
                        )
                    }
                }
            }
        }
        let supervised = std::env::var_os("NOTIFY_SOCKET").is_some()
            || std::env::var_os("INVOCATION_ID").is_some()
            || std::env::var_os("KUBERNETES_SERVICE_HOST").is_some();
        if !confirm && !supervised {
            return Answer::conflict(
                "supervisor_not_detected",
                "no process supervisor detected; pass {\"confirm\":true} to confirm draining and exiting",
            );
        }
        self.node.stop();
        busbar_host::carriers::request_shutdown();
        Answer::new(
            200,
            format!(
                r#"{{"restarting":true,"incarnation_before":{},"note":"draining live requests and exiting for supervisor restart"}}"#,
                self.incarnation
                    .as_deref()
                    .map_or_else(|| "null".to_owned(), quote),
            ),
        )
    }

    /// The answer to `method` on `route` (the path below [`MOUNT`]) for the caller `who`. A read-only caller is
    /// refused every method but a read (403); a config write is held to its `If-Match` first.
    async fn route_async(&self, who: &Who, method: &str, route: &str, request: &Request) -> Answer {
        let read = matches!(method, "GET" | "HEAD");
        if let Some(refused) = self.denied(who, method, route) {
            return refused;
        }
        let config_write = !read
            && (route.starts_with("/groups")
                || route == "/admin-auth"
                || (route.starts_with("/config/") && route != "/config/validate")
                || route.starts_with("/hooks")
                || route.starts_with("/overlay/"));
        if config_write {
            if self.locked {
                return control::locked_refusal();
            }
            if let Err(refused) = self.precondition(Records::new(&request.head)) {
                return refused;
            }
        }
        let body = request.body.as_slice();
        let query = method_and_target(Records::new(&request.head))
            .1
            .split_once('?')
            .map_or("", |(_, q)| q);
        let tagged = |answer: Answer| answer.tagged(self.etag());
        match (method, route) {
            ("GET" | "HEAD", "/openapi.json") => Answer::new(200, OPENAPI),
            ("GET" | "HEAD", "/info") => Answer::new(200, self.info()),
            ("GET" | "HEAD", "/config") => tagged(Answer::new(200, self.config())),
            ("GET" | "HEAD", "/config/diff") => tagged(self.versions.diff(query)),
            ("GET" | "HEAD", "/config/settings") => tagged(self.get_settings()),
            ("POST", "/config/validate") => self.validate_config(body),
            ("GET" | "HEAD", "/auth" | "/admin-auth") => tagged(self.admin_auth()),
            ("POST", "/auth/cache/flush") => self.flush_auth_cache(body),
            ("POST", "/restart") => self.restart(body),
            ("GET" | "HEAD", "/whoami") => Answer::new(200, who.view(self.live().require_if_match)),
            ("GET" | "HEAD", "/config/versions") => self.versions.list(),
            ("GET" | "HEAD", "/hooks") => self.hooks(),
            ("GET" | "HEAD", "/kinds") => planes::list(&self.planes, &self.node.servings(), query),
            _ => {
                if let Some(answer) = route
                    .strip_prefix("/config/versions/")
                    .filter(|_| read)
                    .map(|v| self.versions.one(v))
                    .or_else(|| self.route_hooks(method, route, body))
                    .or_else(|| self.route_overlay_and_plugins(method, route, body))
                    .or_else(|| {
                        planes::instances(&self.planes, &self.node.servings(), method, route)
                    })
                {
                    return answer;
                }
                if let Some(answer) = self.groups.route(self.node.keys(), method, route, body) {
                    let ok = answer.status < 300;
                    if !read {
                        let action = match method {
                            "POST" => "group.create",
                            "DELETE" => "group.delete",
                            _ => "group.update",
                        };
                        let outcome = if ok { "applied" } else { "rejected" };
                        self.node
                            .ledger()
                            .admin(action, route, outcome, &who.principal);
                        if ok {
                            if let Some(summary) = versions::group_write(method, route, body) {
                                self.versions.record(
                                    self.groups.generation(),
                                    &who.principal,
                                    &summary,
                                );
                            }
                        }
                    }
                    return if ok || read { tagged(answer) } else { answer };
                }
                let resume = header(Records::new(&request.head), "last-event-id");
                if let Some(answer) =
                    control::kinds(&self.instances, self.started_at_ms, method, route)
                        .or_else(|| streams::open(route, query, resume).filter(|_| read))
                        .or_else(|| usage::route(&self.node, route, request).filter(|_| read))
                {
                    return answer;
                }
                let audit = Some((self.node.ledger(), who.principal.as_str()));
                let is_mint = (method, route) == ("POST", "/keys");
                let is_rotate =
                    method == "POST" && route.starts_with("/keys/") && route.ends_with("/rotate");
                let run_keys = || {
                    if (is_mint || (method == "PATCH" && route.starts_with("/keys/")))
                        && keys::misnamed_grant(&self.grants, body)
                    {
                        Answer::new(400, "")
                    } else if is_mint {
                        keys::mint_issuing_audited(
                            self.node.keys(),
                            &self.groups,
                            body,
                            &self.shapes,
                            (who.scope.as_str(), who.verbs.as_deref()),
                            audit,
                        )
                    } else {
                        keys::route_query(
                            self.node.keys(),
                            &self.groups,
                            method,
                            route,
                            query,
                            body,
                            audit,
                        )
                        .unwrap_or_else(|| Answer::new(404, ""))
                    }
                };
                let (answer, replayed) = if is_mint || is_rotate {
                    keys::with_idempotency(
                        self.node.store(),
                        &who.principal,
                        method,
                        route,
                        raw_header(Records::new(&request.head), "idempotency-key"),
                        body,
                        run_keys,
                    )
                    .await
                } else {
                    let _key_guard =
                        is_key_mutation(method, route).then(|| lock_of(&self.key_write_lock));
                    if matches!(method, "PATCH" | "DELETE") {
                        if let Some(key_id) = route
                            .strip_prefix("/keys/")
                            .filter(|r| !r.is_empty() && !r.contains('/'))
                        {
                            if let Err(refused) = keys::check_key_if_match(
                                self.node.keys(),
                                key_id,
                                header(Records::new(&request.head), "if-match"),
                                self.live().require_if_match,
                            ) {
                                return refused;
                            }
                        }
                    }
                    (run_keys(), false)
                };
                if !replayed && is_key_mutation(method, route) {
                    if answer.status < 300 {
                        self.node.ledger().seal_admin(answer.status);
                    } else if !keys::is_indeterminate(&answer) {
                        self.audit_key_rejected(who, method, route);
                    }
                }
                answer
            }
        }
    }
}

impl Exchange for Admin {
    async fn serve<R: Respond>(&self, request: &Request, out: &mut R) {
        let head = Records::new(&request.head);
        let (method, target) = method_and_target(head);
        let path = target.split_once('?').map_or(target, |(path, _)| path);
        let route = path
            .strip_prefix(MOUNT)
            .filter(|rest| rest.is_empty() || rest.starts_with('/'));
        if let Some((status, body)) = self.node.probe(method, path) {
            whole(out, status, TEXT, body, &[]);
        } else if let Some(owner) = self
            .issuer
            .as_deref()
            .filter(|_| path == issuer::CONSENT_PATH || path == issuer::OPERATOR_DEVICE_PATH)
        {
            // The issuer's consent page: for an operator the admin chain verifies with full scope and no verb restriction.
            match self.who_req(request) {
                Some(who) if who.scope == "full" && who.permits(method, path) => {
                    let opened = owner.operator(method, target, request).await;
                    let opened = opened.unwrap_or_else(issuer::not_found);
                    let fields: Vec<(&str, &[u8])> = opened
                        .fields
                        .iter()
                        .map(|(name, value)| (name.as_str(), value.as_slice()))
                        .collect();
                    whole(out, opened.status, &opened.kind, &opened.body, &fields);
                }
                who => self.write_refusal(out, if who.is_some() { 403 } else { 401 }),
            }
        } else if let Some(route) = route {
            let who = self.who_req(request);
            let id = format!("r_{:016x}", self.next_id.fetch_add(1, Ordering::Relaxed));
            let mut answer = match &who {
                Some(who) => {
                    if let Some(refused) = self.denied(who, method, route) {
                        refused
                    } else if let Some((refused, first)) = self.spend(who, method, route, path) {
                        if first && is_key_mutation(method, route) {
                            self.audit_key_rejected(who, method, route);
                        }
                        refused
                    } else {
                        let p = (who.principal.as_str(), who.scope == "full");
                        let answer = if let Some(a) =
                            Box::pin(trust::route(&self.node, p, method, route, request)).await
                        {
                            a
                        } else if let Some(a) =
                            Box::pin(rates::route(&self.node, p, method, route, request)).await
                        {
                            a
                        } else if let Some(a) =
                            Box::pin(self.config_write(who, method, route, request)).await
                        {
                            a
                        } else {
                            Box::pin(self.route_async(who, method, route, request)).await
                        };
                        self.meter_groups();
                        answer
                    }
                }
                None => {
                    let retired_reject = self.retired_header.and_then(|retired| {
                        let has = header(head, retired).is_some();
                        if has {
                            eprintln!(
                                " WARN busbar: admin request presented retired header {retired}"
                            );
                        }
                        (has && header(head, "authorization").is_none()).then_some(retired)
                    });
                    if let Some(retired) = retired_reject {
                        self.node.ledger().admin(
                            "admin.retired_header",
                            retired,
                            "rejected",
                            "anonymous",
                        );
                        Answer::refuse(
                            401,
                            "credential_invalid",
                            format!(
                                "{retired} is retired; send the operator credential in Authorization: Bearer <token>"
                            ),
                        )
                    } else if let Some(reason) = self.node.keys().admin_cred_reason(head) {
                        Answer::refuse(401, reason, "missing or invalid admin credential (Bearer)")
                    } else {
                        Answer::new(401, "")
                    }
                }
            };
            // Core's own routes first: only a path core does not serve may be a plane's admin verb (its `connect`), which
            // answers in the plane's own words, for a caller of full scope.
            let unserved =
                answer.status == 404 && answer.refusal.is_none() && answer.body.is_empty();
            if unserved
                && who.as_ref().is_some_and(|who| who.scope == "full")
                && Box::pin(self.node.admin_verb(method, route, request, out)).await
            {
                if let Err(why) = out.flush().await {
                    eprintln!(" WARN busbar: admin answer not written: {why}");
                }
                return;
            }
            // An asynchronous read answered whole (it may scan the journal or long-poll), not a stream.
            match answer.stream.as_deref() {
                Some(streams::Feed::Range { query }) => {
                    let query = query.clone();
                    answer = usage::range(&self.node, &query).await;
                }
                Some(streams::Feed::RecordsWait { query, wait_secs }) => {
                    let (query, wait_secs) = (query.clone(), *wait_secs);
                    answer = usage::records_wait(&self.node, &query, wait_secs).await;
                }
                _ => {}
            }
            if let Some(feed) = answer.stream.take() {
                return streams::serve(&self.node, *feed, &id, out).await;
            }
            let body = match answer.status {
                400.. => Cow::Owned(refusal(&answer, &id)),
                _ => answer.body,
            };
            let mut extra = vec![("x-request-id", id.as_bytes())];
            if answer.status == 401 {
                extra.push(("www-authenticate", CHALLENGE));
            }
            if let Some(etag) = &answer.etag {
                extra.push(("etag", etag.as_bytes()));
            }
            for (name, value) in &answer.fields {
                extra.push((*name, value.as_bytes()));
            }
            whole(out, answer.status, JSON, &body, &extra);
        } else if method == "GET" {
            if path == "/metrics"
                || path == "/metrics/hooks"
                || self.exports.as_deref().is_some_and(|h| h.has_scope(path))
            {
                self.serve_metrics(request, path, out);
            } else if path.starts_with("/metrics/")
                || issuer::owns_path(path)
                || path.starts_with("/.well-known/")
            {
                self.write_refusal(out, 404);
            } else {
                self.write_refusal(out, 401);
            }
        } else if issuer::owns_path(path) || path.starts_with("/.well-known/") {
            self.write_refusal(out, 404);
        } else {
            self.write_refusal(out, 401);
        }
        if let Err(why) = out.flush().await {
            eprintln!(" WARN busbar: admin answer not written: {why}");
        }
    }
}

impl Admin {
    fn serve_metrics<R: Respond>(&self, request: &Request, path: &str, out: &mut R) {
        let head = Records::new(&request.head);
        let Some(who) = self.who_req(request) else {
            return self.write_refusal(out, 401);
        };
        if !who.permits("GET", path) {
            return self.write_refusal(out, 403);
        }
        if rlock(&self.live).telemetry_disabled {
            return self.write_answer(
                out,
                &Answer::refuse(503, "telemetry_disabled", "telemetry is disabled"),
            );
        }
        let repr = negotiate_metrics(header(head, "accept"));
        if repr != MetricsRepr::Json {
            if let Some(res) = self.exports.as_deref().and_then(|h| h.render_scope(path)) {
                return match res {
                    Ok((ct, b)) => {
                        whole(out, 200, ct.as_bytes(), &String::from_utf8_lossy(&b), &[])
                    }
                    Err(why) => whole(
                        out,
                        500,
                        JSON,
                        &format!(
                            r#"{{"error":{{"code":"export_failed","message":{}}}}}"#,
                            quote(&why)
                        ),
                        &[],
                    ),
                };
            }
        }
        let mut families = busbar_engine::metrics::registry().default_families();
        if path == "/metrics/hooks" {
            families.retain(|f| f.name.starts_with("busbar_hook_"));
        }
        let (ct, body) = render_builtin_metrics(&families, repr);
        whole(out, 200, ct, &body, &[]);
    }

    fn write_answer<R: Respond>(&self, out: &mut R, answer: &Answer) {
        let id = format!("r_{:016x}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let body = refusal(answer, &id);
        let mut extra = vec![("x-request-id", id.as_bytes())];
        if answer.status == 401 {
            extra.push(("www-authenticate", CHALLENGE));
        }
        whole(out, answer.status, JSON, &body, &extra);
    }

    fn write_refusal<R: Respond>(&self, out: &mut R, status: u16) {
        self.write_answer(out, &Answer::new(status, ""));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MetricsRepr {
    PlainText,
    OpenMetrics,
    Json,
}

fn negotiate_metrics(accept: Option<&str>) -> MetricsRepr {
    for item in accept.unwrap_or("").split(',') {
        let mut p = item.split(';');
        let media = p.next().unwrap_or("").trim();
        if p.any(|x| {
            x.trim()
                .strip_prefix("q=")
                .is_some_and(|q| q.trim().parse::<f64>().is_ok_and(|v| v <= 0.0))
        }) {
            continue;
        }
        match media.to_ascii_lowercase().as_str() {
            "application/json" => return MetricsRepr::Json,
            "application/openmetrics-text" => return MetricsRepr::OpenMetrics,
            "text/plain" => return MetricsRepr::PlainText,
            _ => {}
        }
    }
    MetricsRepr::PlainText
}

fn render_builtin_metrics(
    families: &[busbar_engine::metrics::Family],
    repr: MetricsRepr,
) -> (&'static [u8], String) {
    use busbar_plugin_sdk::export::{
        FAMILY_COUNTER, FAMILY_GAUGE, FAMILY_SUMMARY, SAMPLE_COUNT, SAMPLE_QUANTILE, SAMPLE_SUM,
    };
    let kind = |k| match k {
        FAMILY_COUNTER => "counter",
        FAMILY_GAUGE => "gauge",
        FAMILY_SUMMARY => "summary",
        _ => "untyped",
    };
    let mut out = String::new();
    if repr == MetricsRepr::Json {
        let fams: Vec<String> = families
            .iter()
            .map(|f| {
                let samples: Vec<String> = f
                    .samples
                    .iter()
                    .map(|s| {
                        let lbls = s
                            .labels
                            .iter()
                            .map(|(k, v)| format!("{}:{}", quote(k), quote(v)))
                            .collect::<Vec<_>>()
                            .join(",");
                        format!(r#"{{"labels":{{{lbls}}},"value":{}}}"#, s.value)
                    })
                    .collect();
                format!(
                    r#"{{"name":{},"type":{},"help":{},"samples":[{}]}}"#,
                    quote(&f.name),
                    quote(kind(f.kind)),
                    quote(&f.help),
                    samples.join(",")
                )
            })
            .collect();
        return (JSON, format!(r#"{{"families":[{}]}}"#, fams.join(",")));
    }
    let esc = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    };
    for f in families {
        let help = f.help.replace('\\', "\\\\").replace('\n', "\\n");
        let _ = write!(
            out,
            "# HELP {} {help}\n# TYPE {} {}\n",
            f.name,
            f.name,
            kind(f.kind)
        );
        for s in &f.samples {
            let suf = match s.role {
                SAMPLE_SUM => "_sum",
                SAMPLE_COUNT => "_count",
                _ => "",
            };
            let mut lbls: Vec<String> = s
                .labels
                .iter()
                .map(|(k, v)| format!("{k}=\"{}\"", esc(v)))
                .collect();
            if s.role == SAMPLE_QUANTILE {
                lbls.push(format!("quantile=\"{}\"", s.bound));
            }
            if lbls.is_empty() {
                let _ = writeln!(out, "{}{suf} {}", f.name, s.value);
            } else {
                let _ = writeln!(out, "{}{suf}{{{}}} {}", f.name, lbls.join(","), s.value);
            }
        }
    }
    if repr == MetricsRepr::OpenMetrics {
        out.push_str("# EOF\n");
        (
            b"application/openmetrics-text; version=1.0.0; charset=utf-8",
            out,
        )
    } else {
        (b"text/plain; version=0.0.4; charset=utf-8", out)
    }
}

/// The envelope of a refused answer: its own body when it wrote one and named no reason, else rc1's envelope for its
/// status with its reason and message (each status's own when it named none).
fn refusal(answer: &Answer, id: &str) -> String {
    let stale = matches!(answer.refusal, Some(("stale_if_match", _)));
    let row = match answer.status {
        400 => "BUSBAR-8105|invalid_request|malformed_body|the request body is not a valid JSON object for this resource",
        401 => "BUSBAR-8102|unauthorized|credential_invalid|missing or invalid admin credential (Bearer)",
        403 => "BUSBAR-8104|forbidden|insufficient_scope|the credential's admin scope does not allow this request",
        404 => "BUSBAR-8101|not_found|unknown_resource|resource not found",
        428 => "BUSBAR-8105|invalid_request|reviewed_digest_required|a precondition the request must state is missing",
        409 if stale => "BUSBAR-8106|version_conflict|stale_if_match|the resource changed",
        409 => "BUSBAR-8107|conflict|state_conflict|the request conflicts with the current state",
        429 => "BUSBAR-8108|rate_limited|mutation_budget|rate_limited",
        500 => "BUSBAR-8109|internal||internal error",
        503 => "BUSBAR-8110|unavailable|unavailable|the request could not be served now; retry",
        _ => return answer.body.clone().into_owned(),
    };
    let mut parts = row.splitn(4, '|');
    let (catalog, code) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let (reason, message) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let (reason, message) = answer
        .refusal
        .as_ref()
        .map_or((reason, message), |(r, m)| (*r, m.as_str()));
    let details = (!answer.body.is_empty()).then_some(answer.body.as_ref());
    envelope(catalog, code, reason, message, id, details)
}

/// rc1's admin error envelope: the catalog code beside the error object.
fn envelope(
    catalog: &str,
    code: &str,
    reason: &str,
    message: &str,
    id: &str,
    details: Option<&str>,
) -> String {
    let retryable = matches!(code, "unavailable" | "rate_limited");
    let reason = if reason.is_empty() {
        "null".to_owned()
    } else {
        quote(reason)
    };
    let details = details.unwrap_or("{}");
    format!(
        r#"{{"code":"{catalog}","error":{{"code":"{code}","reason":{reason},"message":{},"request_id":"{id}","retryable":{retryable},"details":{details}}}}}"#,
        quote(message)
    )
}

/// The raw bytes of the first `name` header (any case) of `head`.
fn raw_header<'h>(head: Records<'h>, name: &str) -> Option<&'h [u8]> {
    head.flatten()
        .filter(|rec| rec.tag == g::PAIR)
        .find_map(|rec| {
            rec.pair()
                .ok()
                .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
        })
}

/// The value of the first `name` header (any case) of `head`.
fn header<'h>(head: Records<'h>, name: &str) -> Option<&'h str> {
    raw_header(head, name).and_then(|value| std::str::from_utf8(value).ok())
}

/// A request body as one JSON object.
pub(crate) fn object(body: &[u8]) -> Option<Value> {
    std::str::from_utf8(body)
        .ok()
        .and_then(|text| yaml::from_str::<Value>(text).ok())
        .filter(Value::is_mapping)
}

/// `GET /config`'s members after `config_digest`: the plane instances and settings, the provider library and
/// the lists this core does not populate yet.
fn configured(settled: &Settled) -> String {
    let mut out = String::from(r#""auth":{},"planes":["#);
    if let Some(inst) = busbar_engine::audit::first_plane_term() {
        let bag = settled.block_json(inst);
        if bag != "{}" {
            let _ = write!(out, r#"{{"instance":{},"settings":{bag}}}"#, quote(inst));
        }
    }
    out.push_str(r#"],"providers":["#);
    for (n, provider) in settled.providers.iter().enumerate() {
        let _ = write!(
            out,
            r#"{}{{"name":{},"protocol":{},"base_url":{}}}"#,
            if n == 0 { "" } else { "," },
            quote(&provider.name),
            quote(&provider.protocol),
            quote(&provider.base_url),
        );
    }
    let hooks = settled.hooks();
    let hook_names: Vec<String> = hooks.iter().map(|h| quote(&h.name)).collect();
    let global_names: Vec<String> = hooks
        .iter()
        .filter(|h| h.global)
        .map(|h| quote(&h.name))
        .collect();
    let _ = write!(
        out,
        r#"],"library":[],"hooks":[{}],"global_hooks":[{}],"reload_to_apply":[]"#,
        hook_names.join(","),
        global_names.join(","),
    );
    out
}

/// Lower-case hex.
fn hex(bytes: &[u8]) -> String {
    busbar_plugin_sdk::codec::hex_lower(bytes)
}

/// The wall clock in unix milliseconds (every admin timestamp reads it).
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
std::thread_local! {
    static TEST_NOW_SECS: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

pub(crate) fn check_etag(
    if_match: Option<&str>,
    require: bool,
    kind: &str,
    current: impl FnOnce() -> Option<String>,
) -> Result<(), Answer> {
    let Some(raw) = if_match.map(str::trim) else {
        return if require {
            Err(Answer::refuse(
                428,
                "precondition_required",
                "If-Match header is required when auth.require_if_match is true",
            ))
        } else {
            Ok(())
        };
    };
    if raw == "*" {
        return Ok(());
    }
    let bare = raw.strip_prefix("W/").unwrap_or(raw);
    if !(bare.len() >= 2 && bare.starts_with('"') && bare.ends_with('"')) {
        return Err(Answer::bad(
            "malformed_if_match",
            format!("malformed If-Match: expected the quoted {kind} ETag or *"),
        ));
    }
    if let Some(cur) = current() {
        if bare != cur {
            return Err(Answer::conflict(
                "stale_if_match",
                format!("If-Match {bare} is stale (current is {cur})"),
            ));
        }
    }
    Ok(())
}

/// [`now_ms`] in whole seconds.
fn now_secs() -> u64 {
    #[cfg(test)]
    if let Some(fixed) = TEST_NOW_SECS.with(std::cell::Cell::get) {
        return fixed;
    }
    now_ms() / 1000
}

fn is_key_mutation(method: &str, route: &str) -> bool {
    !matches!(method, "GET" | "HEAD") && (route == "/keys" || route.starts_with("/keys/"))
}

impl busbar_engine::pipeline::GroupTree for Admin {
    /// A self-serve mint's personal group, provisioned as an admin mint provisions one (rc1's `plan_mint_group`):
    /// kept when it is there already under `parent`, refused when it is under another; the ledger judges it at once.
    fn ensure_leaf(&self, leaf: &str, parent: &str) -> Result<(), String> {
        self.groups.provision(leaf, parent).map_err(|refused| {
            refused.refusal.map_or_else(
                || "the group cannot be provisioned".to_owned(),
                |(_, why)| why,
            )
        })?;
        self.meter_groups();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_engine::authn::Mint;
    use busbar_plugin_sdk::records::{Reply, Writer as _};

    fn admin(chain: Chain, config_only: bool) -> Admin {
        let initial_chain = Arc::new(chain);
        Admin {
            node: Arc::new(
                Node::default()
                    .signing(busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("a signer")),
            ),
            chain: RwLock::new(Arc::clone(&initial_chain)),
            admin_auth_lock: tokio::sync::Mutex::new(()),
            key_write_lock: std::sync::Mutex::new(()),
            boot_chain: RwLock::new(initial_chain),
            boot_source: String::new(),
            live_providers: RwLock::new(String::new()),
            verifiers: RwLock::new(Vec::new()),
            groups: Groups::default(),
            live: RwLock::new(Live {
                configured: String::from(r#""planes":[]"#),
                ..Live::default()
            }),
            providers_path: PathBuf::new(),
            rebuild: None,
            files: None,
            instances: Vec::new(),
            planes: Vec::new(),
            release: "1.6.0",
            config_only,
            locked: false,
            root_config: RwLock::new(Value::Map(Vec::new())),
            hooks_store: RwLock::new(Vec::new()),
            started_at_ms: 7,
            incarnation: None,
            node_id: Some("node_0000000000000001".into()),
            auth_modules: vec!["keys".into()],
            hook_plugins: Vec::new(),
            loaded_plugins: Vec::new(),
            grants: vec!["allowed_pools".to_owned()],
            shapes: Vec::new(),
            versions: versions::Versions::default(),
            issuer: None,
            budget: budget::Budget::default(),
            next_id: AtomicU64::new(1),
            exports: None,
            retired_header: None,
        }
    }

    fn head(pairs: &[(&str, &str)]) -> Reply {
        let mut head = Reply::new();
        for (name, value) in pairs {
            head.put_pair(g::PAIR, name, value.as_bytes())
                .expect("fits");
        }
        head
    }

    fn bearer(token: &str) -> String {
        format!("Bearer {token}")
    }

    fn request(pairs: &[(&str, &str)], body: &[u8]) -> Request {
        Request {
            stream: 0,
            head: head(pairs).as_bytes().to_vec(),
            body: body.to_vec(),
            ..Request::default()
        }
    }

    fn mint(admin: &Admin, scope: Option<&str>) -> (String, String) {
        let asked = Mint {
            name: "k".into(),
            admin: scope.map(str::to_owned),
            ..Mint::default()
        };
        let (key, token) = admin.node.keys().mint(asked).expect("mints");
        (key.id, token)
    }

    #[test]
    fn only_a_key_holding_an_admin_grant_is_admitted_by_a_keys_chain() {
        let admin = admin(Chain(vec![Link::Keys]), false);
        let ((full, full_token), (_, data_token)) =
            (mint(&admin, Some("full")), mint(&admin, None));
        let judge = |token: Option<&str>| {
            let line = token.map(bearer);
            let pairs: Vec<(&str, &str)> =
                line.iter().map(|l| ("Authorization", l.as_str())).collect();
            admin.who(Records::new(head(&pairs).as_bytes()))
        };
        let who = judge(Some(full_token.as_str())).expect("admitted");
        assert_eq!(who.principal, format!("key:{full}"));
        assert_eq!(who.scope, "full");
        assert!(who.view(false).contains(r#""scope":"full""#));
        assert_eq!(judge(Some(data_token.as_str())), None);
        assert_eq!(judge(None), None, "no credential");
        assert_eq!(judge(Some("bbk_not.a.signed.key")), None);
        assert_eq!(judge(Some("not-the-operator-token")), None);
    }

    #[test]
    fn a_read_only_caller_is_refused_every_write() {
        let admin = admin(Chain(vec![Link::Keys]), false);
        let who = Who {
            principal: "key:vk_1".into(),
            kind: "key",
            id: "vk_1".into(),
            scope: "read-only".into(),
            verbs: None,
        };
        let post = request(&[], b"{}");
        assert_eq!(admin.route(&who, "POST", "/keys", &post).status, 403);
        assert_eq!(
            admin.route(&who, "GET", "/keys", &request(&[], b"")).status,
            200
        );
    }

    #[test]
    fn info_states_the_overlay_warning_only_under_config_only() {
        assert!(admin(Chain::default(), true)
            .info()
            .contains(r#""code":"overlay_ignored""#));
        let info = admin(Chain::default(), false).info();
        assert!(info.contains(r#""warnings":[]"#), "{info}");
        assert!(
            info.contains(r#""readiness":{"ready":true,"reasons":[]}"#),
            "{info}"
        );
    }

    #[test]
    fn the_admin_chain_is_replaced_only_when_it_keeps_the_caller() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("rt");
        let admin = admin(Chain(vec![Link::Keys]), false);
        let (_, token) = mint(&admin, Some("full"));
        let line = bearer(&token);
        let who = admin
            .who(Records::new(head(&[("Authorization", &line)]).as_bytes()))
            .expect("admitted");
        let put = |body: &[u8], if_match: Option<&str>| {
            let mut pairs = vec![("Authorization", line.as_str())];
            pairs.extend(if_match.map(|tag| ("If-Match", tag)));
            let req = request(&pairs, body);
            rt.block_on(admin.config_write(&who, "PUT", "/admin-auth", &req))
                .expect("handled by config_write")
        };
        let read = admin.route(&who, "GET", "/admin-auth", &request(&[], b""));
        assert_eq!(
            &*read.body,
            r#"{"configured":true,"modules":["keys"],"default":false}"#
        );
        assert_eq!(read.etag.as_deref(), Some(admin.etag().as_str()));
        let empty = put(br#"{"admin_auth":[]}"#, None);
        assert_eq!(empty.status, 409);
        let unknown = put(br#"{"admin_auth":["corp"]}"#, None);
        assert_eq!(unknown.refusal.map(|r| r.0), Some("unknown_module"));
        let stale = put(br#"{"admin_auth":["keys"]}"#, Some("\"dep_x.9\""));
        assert_eq!(stale.refusal.map(|r| r.0), Some("stale_if_match"));
        let tag = admin.etag();
        let no_store = put(br#"{"admin_auth":["keys"]}"#, Some(tag.as_str()));
        assert_eq!(no_store.status, 503, "{}", no_store.body);
    }

    #[test]
    fn a_refusal_is_rc1s_envelope_with_its_reason() {
        let refused = Answer::refuse(409, "stale_if_match", "If-Match \"a\" is stale");
        let body = refusal(&refused, "r_1");
        assert_eq!(
            body,
            r#"{"code":"BUSBAR-8106","error":{"code":"version_conflict","reason":"stale_if_match","message":"If-Match \"a\" is stale","request_id":"r_1","retryable":false,"details":{}}}"#
        );
        assert!(refusal(&Answer::new(404, ""), "r_2").contains(r#""code":"BUSBAR-8101""#));
        assert!(refusal(&Answer::refuse(409, "bound_keys", "m"), "r_3")
            .contains(r#""code":"BUSBAR-8107""#));
    }

    #[test]
    fn text_is_quoted_as_json() {
        assert_eq!(quote("a\"b\\c\n"), r#""a\"b\\c\n""#);
    }

    #[test]
    fn all_key_mutations_are_audited() {
        let admin = admin(Chain(vec![Link::Keys]), false);
        let (key, token) = mint(&admin, Some("full"));
        let line = bearer(&token);
        let who = admin
            .who(Records::new(head(&[("Authorization", &line)]).as_bytes()))
            .expect("admitted");
        let created = admin.route(&who, "POST", "/keys", &request(&[], br#"{"name":"t"}"#));
        assert_eq!(created.status, 201);
        let id = object(created.body.as_bytes())
            .and_then(|d| d.get("id").and_then(Value::as_str).map(str::to_owned))
            .expect("id");
        assert_eq!(
            admin
                .route(
                    &who,
                    "PATCH",
                    &format!("/keys/{id}"),
                    &request(&[], br#"{"enabled":false}"#)
                )
                .status,
            200
        );
        assert_eq!(
            admin
                .route(
                    &who,
                    "POST",
                    &format!("/keys/{id}/rotate"),
                    &request(&[], b"")
                )
                .status,
            200
        );
        assert_eq!(
            admin
                .route(
                    &who,
                    "POST",
                    &format!("/keys/{id}/revoke"),
                    &request(&[], b"")
                )
                .status,
            200
        );
        assert_eq!(
            admin
                .route(&who, "DELETE", &format!("/keys/{id}"), &request(&[], b""))
                .status,
            204
        );
        let audit = admin.route(&who, "GET", "/audit", &request(&[], b""));
        for action in [
            r#""action":"key.create""#,
            r#""action":"key.update""#,
            r#""action":"key.rotate""#,
            r#""action":"key.revoke""#,
            r#""action":"key.delete""#,
        ] {
            assert!(
                audit.body.contains(action),
                "expected {action} in audit log: {}",
                audit.body
            );
        }
        let _ = key;
    }

    struct ClockPin;
    impl Drop for ClockPin {
        fn drop(&mut self) {
            TEST_NOW_SECS.with(|c| c.set(None));
        }
    }

    #[test]
    fn outer_permission_and_budget_refusals_audit_key_mutations() {
        #[derive(Default)]
        struct Capture {
            status: u32,
            body: Vec<u8>,
        }
        impl Respond for Capture {
            fn emit(&mut self, _: u32, _: u32, parts: &[&[u8]]) -> Result<(), String> {
                if let Some(first) = parts.first() {
                    for rec in Records::new(first).flatten() {
                        if rec.tag == g::H_STATUS {
                            if let Ok(s) = rec.pod::<busbar_plugin_sdk::records::U32Rec>() {
                                self.status = s.value;
                            }
                        }
                    }
                }
                if let Some(body) = parts.get(1) {
                    self.body.extend_from_slice(body);
                }
                Ok(())
            }
            async fn flush(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn cut(&mut self) {}
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("rt");
        let admin = admin(Chain(vec![Link::Keys]), false);
        let (_, ro_token) = mint(&admin, Some("read-only"));
        let (_, full_token) = mint(&admin, Some("full"));
        let call = |method: &str, path: &str, tok: &str, body: &[u8]| -> Capture {
            let mut h = Reply::new();
            h.put_text(g::H_METHOD, method).expect("m");
            h.put_text(g::H_PATH, path).expect("p");
            h.put_pair(g::PAIR, "Authorization", bearer(tok).as_bytes())
                .expect("a");
            let req = Request {
                stream: 0,
                head: h.as_bytes().to_vec(),
                body: body.to_vec(),
                ..Request::default()
            };
            let mut cap = Capture::default();
            rt.block_on(admin.serve(&req, &mut cap));
            cap
        };

        TEST_NOW_SECS.with(|c| c.set(Some(1_700_000_000)));
        let _clock_pin = ClockPin;

        // 1) Read-only caller rejected by outer permission gate -> 403 and audited once per window as rejected key.create.
        let r403 = call("POST", "/api/v1/admin/keys", &ro_token, br#"{"name":"x"}"#);
        assert_eq!(r403.status, 403);
        let r403_dup = call("POST", "/api/v1/admin/keys", &ro_token, br#"{"name":"y"}"#);
        assert_eq!(r403_dup.status, 403);
        let audit_after_403 = admin
            .node
            .ledger()
            .audit("action=key.create")
            .expect("audit");
        assert_eq!(
            audit_after_403.matches(r#""outcome":"rejected""#).count(),
            1,
            "repeated 403 key refusals in the same window must be rate-limited: {audit_after_403}"
        );

        // 2) Full caller exhausts Crud mutation budget (60/min) -> 429 and audited once per window as rejected key.delete.
        for _ in 0..60 {
            let r = call("DELETE", "/api/v1/admin/keys/missing", &full_token, b"");
            assert_eq!(r.status, 404);
        }
        let r429 = call("DELETE", "/api/v1/admin/keys/k_over", &full_token, b"");
        assert_eq!(r429.status, 429);
        let r429_dup = call("DELETE", "/api/v1/admin/keys/k_over2", &full_token, b"");
        assert_eq!(r429_dup.status, 429);
        let audit_after_429 = admin
            .node
            .ledger()
            .audit("action=key.delete&resource=key:k_over")
            .expect("audit");
        assert!(
            audit_after_429.contains(r#""outcome":"rejected""#),
            "{audit_after_429}"
        );
        let audit_after_429_dup = admin
            .node
            .ledger()
            .audit("action=key.delete&resource=key:k_over2")
            .expect("audit");
        assert!(
            !audit_after_429_dup.contains(r#""outcome":"rejected""#),
            "repeated 429 key refusals in the same window must be rate-limited: {audit_after_429_dup}"
        );
    }

    #[test]
    fn mint_honors_idempotency_key_and_root_clear_guards_lockout() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("rt");
        let admin = admin(Chain(vec![Link::Keys]), false);
        let (full_key, full_tok) = mint(&admin, Some("full"));
        let who = Who {
            principal: format!("key:{full_key}"),
            kind: "key",
            id: full_key.clone(),
            scope: "full".into(),
            verbs: None,
        };
        let req1 = request(&[("Idempotency-Key", "mint-idem-r4-1")], br#"{"name":"a"}"#);
        let r1 = admin.route(&who, "POST", "/keys", &req1);
        assert_eq!(r1.status, 201);
        let r2 = admin.route(&who, "POST", "/keys", &req1);
        assert_eq!(r2.status, 201);
        assert_eq!(
            r2.body, r1.body,
            "replayed mint must return identical credential"
        );
        assert!(
            r2.fields
                .iter()
                .any(|(k, v)| *k == "idempotent-replayed" && v == "true"),
            "replay must set idempotent-replayed header: {:?}",
            r2.fields
        );
        assert_eq!(
            admin.node.keys().list().len(),
            2,
            "replay must not mint a second key"
        );

        let req_diff = request(&[("Idempotency-Key", "mint-idem-r4-1")], br#"{"name":"b"}"#);
        let r_diff = admin.route(&who, "POST", "/keys", &req_diff);
        assert_eq!(
            r_diff.status, 409,
            "different body with same key must conflict"
        );
        assert_eq!(admin.node.keys().list().len(), 2);

        let req_bad = request(&[("Idempotency-Key", "bad key!")], br#"{"name":"c"}"#);
        let r_bad = admin.route(&who, "POST", "/keys", &req_bad);
        assert_eq!(
            r_bad.status, 400,
            "malformed Idempotency-Key must be rejected"
        );

        // R3-02: DELETE /overlay/root must refuse with 409 lockout_self if restoring boot_chain would drop caller's full scope.
        let locked_admin = admin;
        *wlock(&locked_admin.boot_chain) = Arc::new(Chain(vec![]));
        let mut h = Reply::new();
        h.put_text(g::H_METHOD, "DELETE").expect("m");
        h.put_text(g::H_PATH, "/api/v1/admin/overlay/root")
            .expect("p");
        h.put_pair(g::PAIR, "Authorization", bearer(&full_tok).as_bytes())
            .expect("a");
        let clear_req = Request {
            stream: 0,
            head: h.as_bytes().to_vec(),
            body: Vec::new(),
            ..Request::default()
        };
        let cleared = rt
            .block_on(locked_admin.config_write(&who, "DELETE", "/overlay/root", &clear_req))
            .expect("config_write");
        assert_eq!(
            cleared.status, 409,
            "root overlay clear must refuse self-lockout: {cleared:?}"
        );
        assert_eq!(
            cleared.refusal.as_ref().map(|(r, _)| *r),
            Some("lockout_self")
        );
        assert_eq!(
            locked_admin.chain().0.len(),
            1,
            "live chain must stay intact on lockout refusal"
        );

        // R4-04: definite 500 (no signing key) releases Idempotency-Key so retry succeeds once configured.
        let r5_admin = self::admin(Chain(vec![Link::Keys]), false);
        r5_admin.node.keys().resign(None);
        let req_ns = request(
            &[("Idempotency-Key", "mint-idem-r5-nosign")],
            br#"{"name":"ns"}"#,
        );
        assert_eq!(r5_admin.route(&who, "POST", "/keys", &req_ns).status, 500);
        r5_admin.node.keys().resign(Some(
            busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("s"),
        ));
        assert_eq!(
            r5_admin.route(&who, "POST", "/keys", &req_ns).status,
            201,
            "definite 500 must release Idempotency-Key reservation"
        );

        // R4-05: clearing an already-empty /overlay/root is a true no-op (changed:false, version/ETag unchanged).
        let gen_before = r5_admin.groups.generation();
        let etag_before = r5_admin.etag();
        let noop = rt
            .block_on(r5_admin.config_write(&who, "DELETE", "/overlay/root", &clear_req))
            .expect("noop clear");
        assert_eq!(noop.status, 200);
        assert!(
            noop.body.contains(r#""changed":false"#),
            "empty root overlay clear must report changed:false: {}",
            noop.body
        );
        assert_eq!(r5_admin.groups.generation(), gen_before);
        assert_eq!(r5_admin.etag(), etag_before);
    }

    #[test]
    fn external_idp_admin_scope_requires_role_binding_and_respects_max_admin_scope() {
        let keys = busbar_engine::Keys::default();
        let make = |roles: &[&str]| {
            Outcome::Verified(Principal::Identity {
                provider: "corp".into(),
                subject: "alice".into(),
                operator: false,
                roles: roles.iter().map(|r| (*r).to_owned()).collect(),
                replay: None,
            })
        };
        let empty = Live::default();
        assert!(
            Who::of(make(&["viewer"]), &keys, &empty).is_none(),
            "external IdP with zero admin_scope role bindings must be refused"
        );
        let capped = Live {
            admin_bindings: vec![
                ("corp".into(), "viewer".into(), "read-only".into()),
                ("corp".into(), "admin".into(), "full".into()),
            ],
            idp_max_scope: vec![("corp".into(), "read-only".into())],
            ..Live::default()
        };
        assert!(Who::of(make(&["unbound"]), &keys, &capped).is_none());
        assert_eq!(
            Who::of(make(&["viewer"]), &keys, &capped)
                .expect("viewer admitted")
                .scope,
            "read-only"
        );
        assert_eq!(
            Who::of(make(&["admin"]), &keys, &capped)
                .expect("capped admin")
                .scope,
            "read-only"
        );
        let full = Live {
            idp_max_scope: vec![("corp".into(), "full".into())],
            ..capped
        };
        assert_eq!(
            Who::of(make(&["admin"]), &keys, &full)
                .expect("full admin")
                .scope,
            "full"
        );
    }

    #[test]
    fn require_if_match_enforces_428_and_reports_in_whoami() {
        let admin = admin(Chain(vec![Link::Keys]), false);
        wlock(&admin.live).require_if_match = true;
        let req_head = Reply::new();
        let err = admin
            .precondition(Records::new(req_head.as_bytes()))
            .expect_err("missing If-Match must return 428");
        assert_eq!(err.status, 428);
        let who = Who {
            principal: "op".into(),
            kind: "operator",
            id: "admin-tokens".into(),
            scope: "full".into(),
            verbs: None,
        };
        assert!(who.view(true).contains(r#""require_if_match":true"#));
    }

    #[test]
    fn builtin_metrics_renders_prometheus_openmetrics_and_json() {
        let fam = vec![busbar_engine::metrics::Family {
            name: "busbar_test_requests_total".into(),
            help: "Test counter".into(),
            kind: busbar_plugin_sdk::export::FAMILY_COUNTER,
            samples: vec![busbar_engine::metrics::Sample {
                role: busbar_plugin_sdk::export::SAMPLE_VALUE,
                bound: f64::NAN,
                value: 42.0,
                labels: vec![("pool".into(), "fast".into())],
            }],
        }];
        let (ct_prom, body_prom) = render_builtin_metrics(&fam, MetricsRepr::PlainText);
        assert!(std::str::from_utf8(ct_prom).unwrap().contains("0.0.4"));
        assert!(body_prom.contains("busbar_test_requests_total{pool=\"fast\"} 42"));
        let (ct_om, body_om) = render_builtin_metrics(&fam, MetricsRepr::OpenMetrics);
        assert!(std::str::from_utf8(ct_om)
            .unwrap()
            .contains("openmetrics-text"));
        assert!(body_om.ends_with("# EOF\n"));
        let (ct_json, body_json) = render_builtin_metrics(&fam, MetricsRepr::Json);
        assert_eq!(ct_json, JSON);
        assert!(body_json.contains(r#""name":"busbar_test_requests_total""#));
    }

    #[test]
    fn wave_c1_admin_endpoints_reflect_real_state_deltas() {
        let mut admin = admin(Chain(vec![Link::Keys]), false);
        admin.incarnation = Some("0123456789abcdef0123456789abcdef".into());
        admin.versions.record(0, "system", "boot");
        let (full_key, _) = mint(&admin, Some("full"));
        let denied_who = Who {
            principal: format!("key:{full_key}"),
            kind: "key",
            id: full_key.clone(),
            scope: "full".into(),
            verbs: Some(Vec::new()),
        };
        assert!(
            !denied_who.permits("GET", "/trust"),
            "explicit empty admin_verbs must deny all routes"
        );
        assert!(denied_who.view(false).contains(r#""verbs_all":false"#));
        let who = Who {
            verbs: None,
            ..denied_who
        };
        assert!(
            who.permits("GET", "/trust"),
            "unrestricted admin_verbs (None) must allow all verbs of scope"
        );
        assert!(who.view(false).contains(r#""verbs_all":true"#));

        // 1) /info carries real config_digest, node_id, engine_identity proof, and readiness invariant.
        let info_ready = admin.route(&who, "GET", "/info", &Request::default());
        assert_eq!(info_ready.status, 200);
        assert!(
            !info_ready.body.contains(r#""config_digest":null"#),
            "config_digest must be real SHA-256 hex: {}",
            info_ready.body
        );
        assert!(
            info_ready
                .body
                .contains(r#""engine_identity":{"identity":"#),
            "engine_identity proof must be signed when auth.signing_key is present: {}",
            info_ready.body
        );
        assert!(
            info_ready
                .body
                .contains(r#""readiness":{"ready":true,"reasons":[]}"#),
            "ready node must have empty reasons: {}",
            info_ready.body
        );

        // 2) POST /auth/cache/flush returns 200 and preserves replay protection.
        assert_eq!(
            admin.node.keys().claim_replay("admin:op", b"nonce-1", 60),
            Some(true)
        );
        assert_eq!(
            admin.node.keys().claim_replay("admin:op", b"nonce-1", 60),
            Some(false)
        );
        let flushed = admin.route(&who, "POST", "/auth/cache/flush", &request(&[], br#"{}"#));
        assert_eq!(flushed.status, 200);
        assert_eq!(
            admin.node.keys().claim_replay("admin:op", b"nonce-1", 60),
            Some(false),
            "POST /auth/cache/flush must never clear replay protection"
        );

        // 3) POST /plugins/reload & /plugins/rollback return honest 501 (never fake 200).
        assert_eq!(
            admin
                .route(&who, "POST", "/plugins/reload", &request(&[], br#"{}"#))
                .status,
            501
        );
        assert_eq!(
            admin
                .route(&who, "POST", "/plugins/rollback", &request(&[], br#"{}"#))
                .status,
            501
        );

        // 4) GET /config/diff computes real hook delta between versions.
        admin.versions.record_with(
            1,
            "op",
            "add hook",
            vec![("h1".into(), Value::Map(Vec::new()))],
            vec!["h1".into()],
        );
        let mut h = Reply::new();
        h.put_text(g::H_METHOD, "GET").expect("m");
        h.put_text(g::H_PATH, "/api/v1/admin/config/diff?from=0&to=1")
            .expect("p");
        let diff_req = Request {
            head: h.as_bytes().to_vec(),
            ..Request::default()
        };
        let diff = admin.route(&who, "GET", "/config/diff", &diff_req);
        assert_eq!(diff.status, 200);
        assert!(
            diff.body.contains(r#""added":["h1"]"#),
            "config diff must report added hook: {}",
            diff.body
        );

        // 5) GET /keys/{id} returns ETag and PATCH rejects stale If-Match with 409.
        let key_get = admin.route(
            &who,
            "GET",
            &format!("/keys/{full_key}"),
            &Request::default(),
        );
        assert_eq!(key_get.status, 200);
        assert!(key_get.etag.is_some(), "GET /keys/{{id}} must carry ETag");
        let stale_patch = admin.route(
            &who,
            "PATCH",
            &format!("/keys/{full_key}"),
            &request(&[("If-Match", "\"stale\"")], br#"{"enabled":true}"#),
        );
        assert_eq!(stale_patch.status, 409);

        // 6) POST /restart with confirm:true flips node readiness to ready:false with reasons:["draining"].
        let restarted = admin.route(
            &who,
            "POST",
            "/restart",
            &request(&[], br#"{"confirm":true}"#),
        );
        assert_eq!(restarted.status, 200);
        let info_draining = admin.route(&who, "GET", "/info", &Request::default());
        assert!(
            info_draining
                .body
                .contains(r#""readiness":{"ready":false,"reasons":["draining"]}"#),
            "draining node must report ready:false with draining reason: {}",
            info_draining.body
        );
    }

    struct MetricsCapture {
        head: Vec<u8>,
        body: Vec<u8>,
        cut: bool,
    }

    impl Respond for MetricsCapture {
        fn emit(&mut self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
            use busbar_plugin_sdk::transport as t;
            let mut idx = 0;
            if pieces & t::E_HEAD != 0 {
                if let Some(p) = parts.get(idx) {
                    self.head.extend_from_slice(p);
                }
                idx += 1;
            }
            if pieces & t::E_BODY != 0 {
                if let Some(p) = parts.get(idx) {
                    self.body.extend_from_slice(p);
                }
            }
            Ok(())
        }

        async fn flush(&mut self) -> Result<(), String> {
            Ok(())
        }

        fn cut(&mut self) {
            self.cut = true;
        }
    }

    fn gunzip_stored_for_test(gz: &[u8]) -> Vec<u8> {
        assert!(gz.len() >= 18, "gzip stream too short: {}", gz.len());
        assert_eq!(&gz[..10], &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff]);
        let mut pos = 10usize;
        let mut out = Vec::new();
        loop {
            assert!(pos + 5 <= gz.len() - 8, "truncated deflate block header");
            let hdr = gz[pos];
            let bfinal = hdr & 1;
            let btype = (hdr >> 1) & 3;
            assert_eq!(btype, 0, "expected stored deflate block");
            let len = u16::from_le_bytes([gz[pos + 1], gz[pos + 2]]);
            let nlen = u16::from_le_bytes([gz[pos + 3], gz[pos + 4]]);
            assert_eq!(len, !nlen, "invalid NLEN complement");
            pos += 5;
            let end = pos + usize::from(len);
            assert!(end <= gz.len() - 8, "stored block exceeds payload");
            out.extend_from_slice(&gz[pos..end]);
            pos = end;
            if bfinal == 1 {
                break;
            }
        }
        assert_eq!(pos + 8, gz.len(), "trailing bytes after gzip trailer");
        let mut crc = !0u32;
        for &b in &out {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
            }
        }
        let got_crc = u32::from_le_bytes([gz[pos], gz[pos + 1], gz[pos + 2], gz[pos + 3]]);
        let got_isize = u32::from_le_bytes([gz[pos + 4], gz[pos + 5], gz[pos + 6], gz[pos + 7]]);
        assert_eq!(got_crc, !crc, "CRC32 mismatch");
        assert_eq!(
            got_isize,
            u32::try_from(out.len() & 0xffff_ffff).unwrap_or(0),
            "ISIZE mismatch"
        );
        out
    }

    #[test]
    fn metrics_accept_q_negotiation_and_gzip_encoding_parse() {
        let neg = |accept: Option<&str>| match negotiate_metrics(accept) {
            MetricsRepr::PlainText => "text",
            MetricsRepr::OpenMetrics => "om",
            MetricsRepr::Json => "json",
        };
        for (accept, want) in [
            (
                "text/plain;version=0.0.4;q=0.5, application/openmetrics-text;version=1.0.0;q=0.9",
                "om",
            ),
            (
                "application/openmetrics-text;version=1.0.0,application/openmetrics-text;version=0.0.1;q=0.75,text/plain;version=0.0.4;q=0.5,*/*;q=0.1",
                "om",
            ),
            (
                "application/openmetrics-text;version=1.0.0;q=0.1, text/plain;q=0.9",
                "text",
            ),
            (
                "application/openmetrics-text;version=1.0.0;q=0, text/plain;q=0.5",
                "text",
            ),
            (
                "application/openmetrics-text;version=2.0.0;q=1.0, text/plain;q=0.5",
                "text",
            ),
            (
                "application/openmetrics-text;version=2.0.0;q=1.0, application/openmetrics-text;version=1.0.0;q=0.6, text/plain;q=0.4",
                "om",
            ),
            ("application/openmetrics-text; Q=0.8, text/plain; Q=0.2", "om"),
            ("application/json;q=0.9, text/plain;q=0.5", "json"),
            ("*/*", "text"),
            ("application/json;q=0.5, */*", "text"),
            ("application/openmetrics-text, */*;q=0.1", "om"),
            ("application/openmetrics-text, */*", "om"),
            ("text/plain;q=0, */*;q=0.8", "om"),
            (
                "text/plain;q=0, application/openmetrics-text;q=0.8, */*;q=0.9",
                "json",
            ),
            (
                "text/plain;version=9;q=1, application/openmetrics-text;q=0.9",
                "om",
            ),
            ("application/*;q=0.9, text/plain;q=0.5", "om"),
        ] {
            assert_eq!(neg(Some(accept)), want, "{accept}");
        }
        assert_eq!(neg(None), "text");

        for (enc, want) in [
            ("gzip", true),
            ("deflate, gzip;q=0.8", true),
            ("GZIP; Q=0.5", true),
            ("x-gzip", true),
            ("identity;q=0, *;q=1", true),
            ("gzip;q=0", false),
            ("gzip;q=0, *", false),
            ("*;q=0", false),
            ("br, deflate", false),
        ] {
            assert_eq!(accepts_gzip(Some(enc)), want, "{enc}");
        }
        assert!(!accepts_gzip(None));
    }

    #[test]
    fn text_to_openmetrics_enforces_abnf_and_gzip_round_trips() {
        let prom = concat!(
            "# arbitrary comment should be stripped\r\n",
            "# HELP busbar_billing_truncated_total Units \"truncated\" by plane\r\n",
            "# TYPE busbar_billing_truncated_total counter\r\n",
            "busbar_billing_truncated_total 0\r\n",
            "\r\n",
            "# HELP work_items Already \\\"escaped\\\" and \"raw\"\n",
            "# TYPE work_items counter\n",
            "work_items{source=\"a\"} 2\n",
            "\n",
            "# HELP busbar_misc Misc metric\n",
            "# TYPE busbar_misc untyped\n",
            "busbar_misc 1\n",
            "\n",
            "  # indented comment\n",
            "# TYPE jobs_created counter\n",
            "  jobs_created 1\n",
        );
        let om = text_to_openmetrics(prom);
        assert!(!om.contains('\r'), "must be LF-only: {om:?}");
        assert!(!om.contains("\n\n"), "must contain no blank lines: {om:?}");
        assert!(
            !om.contains("arbitrary comment"),
            "non-metadata comments forbidden in OM 1.0: {om:?}"
        );
        assert!(om.contains("# HELP busbar_billing_truncated Units \\\"truncated\\\" by plane\n"));
        assert!(om.contains("# TYPE busbar_billing_truncated counter\n"));
        assert!(om.contains("busbar_billing_truncated_total 0\n"));
        assert!(om.contains("# HELP work_items Already \\\"escaped\\\" and \\\"raw\\\"\n"));
        assert!(om.contains("# TYPE work_items counter\n"));
        assert!(om.contains("work_items_total{source=\"a\"} 2\n"));
        assert!(om.contains("# TYPE busbar_misc unknown\n"));
        assert!(om.contains("# TYPE jobs_created counter\njobs_created_total 1\n"));
        assert!(!om.contains("indented"));
        assert!(om.ends_with("# EOF\n"));
        assert_eq!(text_to_openmetrics(""), "# EOF\n");

        // Built-in renderer must format non-finite floats per OpenMetrics ABNF (+Inf/-Inf/NaN).
        let counter = |name: &str, value: f64| busbar_engine::metrics::Family {
            name: name.into(),
            help: "Requests".into(),
            kind: busbar_plugin_sdk::export::FAMILY_COUNTER,
            samples: vec![busbar_engine::metrics::Sample {
                role: busbar_plugin_sdk::export::SAMPLE_VALUE,
                bound: f64::NAN,
                value,
                labels: Vec::new(),
            }],
        };
        let fams = vec![
            counter("busbar_requests_total", 3.0),
            counter("busbar_jobs", 1.0),
            busbar_engine::metrics::Family {
                name: "busbar_edge_gauge".into(),
                help: "Edge \"values\"".into(),
                kind: busbar_plugin_sdk::export::FAMILY_GAUGE,
                samples: vec![
                    busbar_engine::metrics::Sample {
                        role: busbar_plugin_sdk::export::SAMPLE_VALUE,
                        bound: f64::NAN,
                        value: f64::INFINITY,
                        labels: vec![("k".into(), "pos".into())],
                    },
                    busbar_engine::metrics::Sample {
                        role: busbar_plugin_sdk::export::SAMPLE_VALUE,
                        bound: f64::NAN,
                        value: f64::NEG_INFINITY,
                        labels: vec![("k".into(), "neg".into())],
                    },
                    busbar_engine::metrics::Sample {
                        role: busbar_plugin_sdk::export::SAMPLE_VALUE,
                        bound: f64::NAN,
                        value: f64::NAN,
                        labels: vec![("k".into(), "nan".into())],
                    },
                ],
            },
        ];
        let (ct, body) = render_builtin_metrics(&fams, MetricsRepr::OpenMetrics);
        assert_eq!(ct, OPENMETRICS_CT);
        assert!(body.contains("# HELP busbar_edge_gauge Edge \\\"values\\\"\n"));
        assert!(body.contains("busbar_edge_gauge{k=\"pos\"} +Inf\n"));
        assert!(body.contains("busbar_edge_gauge{k=\"neg\"} -Inf\n"));
        assert!(body.contains("busbar_edge_gauge{k=\"nan\"} NaN\n"));
        assert!(body.contains("# HELP busbar_requests Requests\n# TYPE busbar_requests counter\n"));
        assert!(body.contains("\nbusbar_requests_total 3\n"));
        assert!(body.contains("# TYPE busbar_jobs counter\nbusbar_jobs_total 1\n"));
        assert!(!body.contains("untyped"));
        assert!(body.ends_with("# EOF\n"));

        // Verify RFC 1952 gzip round-trip for empty, small, and multi-chunk (>64 KiB) payloads.
        assert_eq!(gunzip_stored_for_test(&gzip_stored(b"")), b"");
        assert_eq!(
            gunzip_stored_for_test(&gzip_stored(om.as_bytes())),
            om.as_bytes()
        );
        let big = vec![b'x'; 70_000];
        assert_eq!(gunzip_stored_for_test(&gzip_stored(&big)), big);
    }

    #[test]
    fn serve_metrics_negotiates_openmetrics_and_gzip_end_to_end() {
        let admin = admin(Chain(vec![Link::Keys]), false);
        let (_, token) = mint(&admin, Some("full"));
        let auth = bearer(&token);
        let rt = busbar_host::rt::current_thread().expect("test rt");

        let mut h = Reply::new();
        h.put_text(g::H_METHOD, "GET").expect("m");
        h.put_text(g::H_PATH, "/metrics").expect("p");
        h.put_pair(g::PAIR, "Authorization", auth.as_bytes())
            .expect("a");
        h.put_pair(
            g::PAIR,
            "Accept",
            b"text/plain;version=0.0.4;q=0.5, application/openmetrics-text;version=1.0.0;q=0.9",
        )
        .expect("acc");
        h.put_pair(g::PAIR, "Accept-Encoding", b"deflate, gzip;q=0.8")
            .expect("ae");
        let req = Request {
            head: h.as_bytes().to_vec(),
            ..Request::default()
        };
        let mut cap = MetricsCapture {
            head: Vec::new(),
            body: Vec::new(),
            cut: false,
        };
        rt.block_on(admin.serve(&req, &mut cap));
        assert!(!cap.cut, "response must not be cut");
        let recs = Records::new(&cap.head);
        assert_eq!(
            header(recs, "content-type").map(str::as_bytes),
            Some(OPENMETRICS_CT)
        );
        assert_eq!(header(recs, "content-encoding"), Some("gzip"));
        assert_eq!(header(recs, "vary"), Some("Accept, Accept-Encoding"));
        assert_eq!(
            header(recs, "content-length"),
            Some(cap.body.len().to_string().as_str())
        );
        let plain = gunzip_stored_for_test(&cap.body);
        let text = std::str::from_utf8(&plain).expect("valid UTF-8");
        assert!(!text.is_empty());
        assert!(!text.contains('\r'));
        assert!(!text.contains("\n\n"));
        assert!(text.ends_with("# EOF\n"));
    }
}
#[cfg(test)]
mod budget_tests;
#[cfg(test)]
mod rates_tests;
