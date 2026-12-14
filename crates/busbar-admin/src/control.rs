// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin chain's routes (`GET`/`PUT /admin-auth`, rc1's lock-out guard), the configuration routes (`POST
//! /config/apply` and `/config/reload`) and the instance listing (`GET /kinds/{kind}/instances`).
//!
//! An apply or reload publishes the next generation: the configuration it runs as it is; a changed one judged,
//! opened and compiled as boot does (the core's [`crate::Rebuild`]) and its plane servings swapped in whole, or
//! refused with nothing changed.

use busbar_config::load::DocExt as _;
use std::sync::Arc;

use busbar_engine::{Chain, Link};
use busbar_host::carriers::Request;
use busbar_host::Image;
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::records::Records;
use busbar_plugin_sdk::yaml::{self, prelude::*};

use crate::{hex, object, quote, rlock, wlock, Admin, Answer, Instance, Live, Who};

/// The built-in key verifier's chain name.
const KEYS: &str = "keys";

/// Reads `providers_path` from disk: missing file (`NotFound`) yields empty catalog; any other I/O error fails closed.
fn read_providers_disk(path: &std::path::Path) -> Result<String, Answer> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(Answer::refuse(
            500,
            "providers_read_failed",
            format!("cannot read providers catalog `{}`: {e}", path.display()),
        )),
    }
}

/// Extracts `global_hooks` sequence from a config YAML/JSON document text.
pub(crate) fn global_hooks_of(source: &str) -> Vec<String> {
    let Ok(d) = yaml::from_str::<Value>(source) else {
        return Vec::new();
    };
    let mut out: Vec<String> = d
        .map_of("hooks")
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| {
            (v.bool_of("global") == Some(true))
                .then(|| k.as_str().map(str::to_owned))
                .flatten()
        })
        .collect();
    if let Some(seq) = d.seq_of("global_hooks") {
        for name in seq.iter().filter_map(Value::as_str) {
            if !out.iter().any(|h| h == name) {
                out.push(name.to_owned());
            }
        }
    }
    out
}

/// Loads a persisted `POST /config/apply` overlay `(config, providers)` from `store` when
/// `base_source` does not set `config.locked: true`. Fails closed on Store read or decode error.
pub fn load_persisted_config_overlay(
    store: &Arc<busbar_engine::store::CoreStore>,
    base_source: &str,
) -> Result<Option<(String, Option<String>)>, String> {
    let locked = yaml::from_str::<Value>(base_source)
        .ok()
        .and_then(|d| d.get("config")?.get("locked")?.as_bool())
        == Some(true);
    if locked {
        return Ok(None);
    }
    let Some(raw) =
        busbar_engine::store::host_get_sync(store, "admin-overlay", "overlay", b"config")
            .map_err(|why| format!("cannot read persisted config overlay from store: {why}"))?
    else {
        return Ok(None);
    };
    let text = std::str::from_utf8(&raw)
        .map_err(|_| "persisted config overlay in store is not valid UTF-8".to_owned())?;
    if let Ok(doc) = yaml::from_str::<Value>(text) {
        if doc.u64_of("__busbar_overlay_bundle") == Some(1) {
            let cfg = doc
                .str_of("config")
                .ok_or_else(|| "persisted config overlay bundle missing `config`".to_owned())?
                .to_owned();
            let prov = match doc.get("providers") {
                None | Some(Value::Null) => None,
                Some(Value::Text(s)) => Some(s.clone()),
                Some(_) => {
                    return Err("persisted config overlay bundle has invalid `providers`".to_owned())
                }
            };
            return Ok(Some((cfg, prov)));
        }
    }
    Ok(Some((text.to_owned(), None)))
}

/// Loads a persisted `PUT /admin-auth` overlay from the configured store on boot, rebuilding the admin chain
/// against the admitted `verifiers`. Returns `None` if no overlay is stored or any name no longer resolves.
pub(crate) fn load_persisted_admin_auth(
    node: &busbar_engine::Node,
    verifiers: &[crate::Verifier],
) -> Option<Chain> {
    let warn = |why: &str| {
        eprintln!("busbar: warning: persisted admin-auth {why}; using config.yaml admin chain");
        None
    };
    let raw = match busbar_engine::store::host_get_sync(
        node.store()?,
        "admin-overlay",
        "overlay",
        b"admin_auth",
    ) {
        Ok(Some(raw)) => raw,
        Ok(None) => return None,
        Err(why) => return warn(&format!("overlay load failed ({why})")),
    };
    let seq = std::str::from_utf8(&raw)
        .ok()
        .and_then(|t| yaml::from_str::<Value>(t).ok())
        .and_then(|v| v.as_sequence().cloned())
        .filter(|s| !s.is_empty());
    let Some(seq) = seq else {
        return warn("overlay is malformed");
    };
    let Some(asked) = seq.iter().map(Value::as_str).collect::<Option<Vec<_>>>() else {
        return warn("entry is not a string");
    };
    build_chain(&asked, verifiers)
        .map_or_else(|n| warn(&format!("verifier '{n}' is unavailable")), Some)
}

fn build_chain(asked: &[&str], verifiers: &[crate::Verifier]) -> Result<Chain, String> {
    let to_link = |&name: &&str| match name {
        KEYS => Ok(Link::Keys),
        _ => verifiers
            .iter()
            .find(|v| v.name == name)
            .map(|v| Link::Plugin {
                name: v.name.clone(),
                auth: Arc::clone(&v.auth),
                operator: v.operator,
            })
            .ok_or_else(|| name.to_owned()),
    };
    asked
        .iter()
        .map(to_link)
        .collect::<Result<Vec<_>, _>>()
        .map(Chain)
}

fn same_catalog(a: &str, b: &str) -> bool {
    match (yaml::from_str::<Value>(a), yaml::from_str::<Value>(b)) {
        (Ok(va), Ok(vb)) => yaml::same_tree(&va, &vb),
        _ => a.trim() == b.trim(),
    }
}

fn to_json(v: &Value) -> String {
    let mut out = String::new();
    busbar_config::load::json(v, &mut out);
    out
}

/// The chain names of `chain`'s members, in order.
fn names(chain: &Chain) -> Vec<String> {
    chain
        .0
        .iter()
        .map(|link| match link {
            Link::Anonymous => "anonymous".to_owned(),
            Link::Keys => KEYS.to_owned(),
            Link::Plugin { name, .. } => name.clone(),
        })
        .collect()
}

/// A JSON array of strings.
fn strings(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|item| quote(item)).collect();
    format!("[{}]", quoted.join(","))
}

impl Admin {
    /// `GET /admin-auth`: the admin chain in force.
    pub(crate) fn admin_auth(&self) -> Answer {
        let modules = names(&self.chain());
        let is_default = self
            .verifiers
            .iter()
            .find(|v| v.operator)
            .is_some_and(|op| modules.len() == 2 && modules[0] == op.name && modules[1] == KEYS);
        Answer::new(
            200,
            format!(
                r#"{{"configured":{},"modules":{},"default":{}}}"#,
                !modules.is_empty(),
                strings(&modules),
                is_default,
            ),
        )
    }

    fn allows_full_caller(&self, chain: &Chain, request: &Request) -> bool {
        let peer = request.peer.map(|p| p.to_string()).unwrap_or_default();
        let cert = request.tls_peer_cert.as_deref().unwrap_or(&[]);
        let outcome = chain.authenticate_with_peer(
            Records::new(&request.head),
            &[],
            &peer,
            cert,
            self.node.keys(),
        );
        Who::of(outcome, self.node.keys(), &self.live()).is_some_and(|who| who.scope == "full")
    }

    /// `PUT /admin-auth`: `{"admin_auth": [names]}` replaces the admin chain. An empty chain, a name no admitted
    /// auth plugin answers (and not `keys`), and a chain that would not grant the caller full scope are refused.
    pub(crate) async fn put_admin_auth(&self, request: &Request) -> Answer {
        let invalid =
            |why: &str| Answer::refuse(400, "malformed_body", format!("invalid body: {why}"));
        let Some(doc) = object(&request.body) else {
            return invalid("expected a JSON object");
        };
        let asked = match doc.as_mapping().map(Vec::as_slice) {
            Some([(k, v)]) if k.as_str() == Some("admin_auth") => match v.as_sequence() {
                Some(items) => match items
                    .iter()
                    .map(|i| i.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()
                {
                    Some(names) => names,
                    None => return invalid("invalid type for `admin_auth`: expected a string"),
                },
                None => return invalid("invalid type for `admin_auth`: expected a sequence"),
            },
            Some(m) => {
                if let Some((k, _)) = m.iter().find(|(k, _)| k.as_str() != Some("admin_auth")) {
                    return invalid(&format!(
                        "unknown field `{}`, expected `admin_auth`",
                        k.as_str().unwrap_or_default()
                    ));
                }
                return invalid("missing field `admin_auth`");
            }
            None => return invalid("missing field `admin_auth`"),
        };
        if asked.is_empty() {
            return Answer::conflict("state_conflict", "an empty admin_auth chain identifies no one: 1.6.0 has no open admin posture, so it would lock every caller out of the admin API. Name at least one admin provider; nothing was changed");
        }
        let asked_refs: Vec<&str> = asked.iter().map(String::as_str).collect();
        let candidate = match build_chain(&asked_refs, &self.verifiers) {
            Ok(chain) => chain,
            Err(name) => {
                return Answer::bad(
                    "unknown_module",
                    format!(
                    "admin_auth names '{name}', which no admitted `kind: auth` plugin answers to"
                ),
                )
            }
        };
        if !self.allows_full_caller(&candidate, request) {
            return Answer::conflict("lockout_self", "the new admin_auth chain would not grant THIS caller full scope — refusing to lock you out. Authenticate with a credential the new chain accepts (at full scope) and retry, or change the chain in config.yaml and restart");
        }
        let serialized = strings(&asked);
        let Some(store) = self.node.store() else {
            return Answer::refuse(
                503,
                "store_unavailable",
                "cannot persist admin_auth overlay: no store is configured",
            );
        };
        if let Err(err) = write_admin_auth_overlay(store, Some(serialized.as_bytes())).await {
            return err;
        }
        *wlock(&self.chain) = Arc::new(candidate);
        let version = self.groups.publish();
        Answer::new(200, format!(r#"{{"configured":true,"modules":{serialized},"applied":true,"config_version":{version},"note":"stored in the config overlay: kept across every config change, reload and restart; DELETE /api/v1/admin/overlay/root returns to config.yaml's auth.admin_auth"}}"#)).tagged(self.etag())
    }

    pub(crate) async fn apply(&self, body: &[u8]) -> Answer {
        let malformed =
            |why: &str| Answer::bad("malformed_body", format!("malformed config body: {why}"));
        let Some(doc) = object(body) else {
            return malformed("expected a JSON object");
        };
        let (mut config, mut providers) = (None, None);
        for (key, value) in doc.pairs() {
            match key.as_str().unwrap_or_default() {
                "config" => config = Some(value),
                "providers" => providers = Some(value),
                other => {
                    return malformed(&format!(
                        "unknown field `{other}`, expected `config` or `providers`"
                    ))
                }
            }
        }
        let Some(config) = config else {
            return malformed("missing field `config`");
        };
        if !config.is_mapping() || providers.is_some_and(|p| !p.is_mapping()) {
            return malformed("`config` and `providers` are JSON objects");
        }
        if config.get("config_version").is_none() {
            return invalid("config.yaml: missing required `config_version: 1`".into());
        }
        if config.at_bool("config", "locked") == Some(true) {
            return invalid(
                "config.locked: true cannot be set via live overlay; edit config.yaml and restart"
                    .into(),
            );
        }
        let running = self.live_doc();
        let disk = match read_providers_disk(&self.providers_path) {
            Ok(d) => d,
            Err(e) => return e,
        };
        let live_cat = rlock(&self.live_providers).clone();
        let applied_text = to_json(config);
        let providers_text = providers.map(to_json);
        let target_cat = providers_text.as_deref().unwrap_or(&disk);
        let same_cat = same_catalog(target_cat, &live_cat);
        let same = yaml::same_tree(config, &running) && same_cat;
        let persist = self.node.store().is_some() && !self.locked;
        let version = if same {
            if let Some(store) = self.node.store().filter(|_| persist) {
                if let Err(err) =
                    write_config_overlay(store, Some((&applied_text, providers_text.as_deref())))
                        .await
                {
                    return err;
                }
            }
            self.groups.publish()
        } else {
            let catalog = providers_text.clone().unwrap_or(disk);
            let overlay = persist.then_some(OverlayOp::Save {
                config: &applied_text,
                providers: providers_text.as_deref(),
            });
            let settled = match busbar_config::load::read_with(
                &applied_text,
                &catalog,
                self.providers_path.clone(),
            ) {
                Ok(s) => s,
                Err(r) => return invalid(r.to_string()),
            };
            match Box::pin(self.next_with(settled, false, false, overlay, Some(catalog))).await {
                Ok(v) => v,
                Err(refused) => return refused,
            }
        };
        let note = if persist {
            "persisted in Store overlay (survives restarts; revert with DELETE /api/v1/admin/overlay/config)"
        } else {
            "live until the next reload/restart returns to disk truth; persist by updating config.yaml"
        };
        Answer::new(
            200,
            format!(
                r#"{{"applied":true,"persisted":{persist},"config_version":{version},"note":{}}}"#,
                quote(note)
            ),
        )
        .tagged(self.etag())
    }

    pub(crate) async fn reload(&self) -> Answer {
        let Some((path, providers)) = &self.files else {
            return Answer::refuse(400, "no_disk_base", "this busbar was started without config files (ephemeral mode); there is nothing to reload");
        };
        let read = match busbar_config::load_as(path, providers.as_deref(), self.config_only) {
            Ok(read) => read,
            Err(r) => return invalid(r.to_string()),
        };
        let disk_cat = read_providers_disk(&read.providers_path).unwrap_or_default();
        let clear_overlay =
            (!self.locked && self.node.store().is_some()).then_some(OverlayOp::Clear);
        let same = {
            let live = self.live();
            read.source == live.source
                && read.providers == live.providers
                && same_catalog(&disk_cat, &rlock(&self.live_providers))
        };
        let version = if same
            && clear_overlay.is_none()
            && read.unset.is_empty()
            && read.refusals.is_empty()
        {
            self.groups.publish()
        } else {
            match Box::pin(self.next_with(read, false, true, clear_overlay, Some(disk_cat))).await {
                Ok(v) => v,
                Err(refused) => return refused,
            }
        };
        Answer::new(
            200,
            format!(r#"{{"reloaded":true,"config_version":{version}}}"#),
        )
        .tagged(self.etag())
    }

    /// Rebuilds the admin auth chain from `settled`'s `auth.admin_auth` against admitted `self.verifiers`.
    fn rebuild_admin_chain(&self, settled: &busbar_config::Settled) -> Result<Chain, Answer> {
        let ops: Vec<&str> = self
            .verifiers
            .iter()
            .filter(|v| v.operator)
            .map(|v| v.name.as_str())
            .collect();
        let members = settled.chains_with_operators(&ops).admin;
        let mut names = Vec::with_capacity(members.len());
        for m in &members {
            match m {
                busbar_config::Member::Keys => names.push(KEYS),
                busbar_config::Member::Provider { name, .. } => names.push(name.as_str()),
                busbar_config::Member::Anonymous => {
                    return Err(invalid("auth.admin_auth cannot include `anonymous`".into()));
                }
            }
        }
        build_chain(&names, &self.verifiers).map_err(|name| {
            invalid(format!(
                "auth.admin_auth names '{name}', which no admitted `kind: auth` plugin answers to"
            ))
        })
    }

    async fn next_with(
        &self,
        settled: busbar_config::Settled,
        clear_admin_auth: bool,
        update_boot_chain: bool,
        overlay: Option<OverlayOp<'_>>,
        next_providers: Option<String>,
    ) -> Result<u64, Answer> {
        if let Some(name) = settled.unset.first() {
            return Err(invalid(format!(
                "config.yaml: unset environment variable: {name}"
            )));
        }
        if !settled.refusals.is_empty() {
            return Err(invalid(listed(&settled.refusals)));
        }
        // The signing key it names is read before anything is swapped: one that does not resolve refuses it.
        let signer = busbar_engine::tokens::Signer::configured(&settled).map_err(invalid)?;
        let Some(rebuild) = &self.rebuild else {
            return Err(changed());
        };
        let next_admin_chain = Arc::new(self.rebuild_admin_chain(&settled)?);
        let candidate_blocked = crate::blocked_hosts(&settled.source.0).ok_or_else(|| {
            invalid(
                "config.yaml: invalid document while parsing security.blocked_metadata_hosts"
                    .into(),
            )
        })?;
        let (servings, chain) =
            busbar_host::needs::with_candidate_blocked_hosts(candidate_blocked.clone(), || {
                (rebuild.0)(&settled)
            })
            .map_err(|refusals| invalid(listed(&refusals)))?;
        // rc1's `stage`: the kept trust rulings are read before the generation is published, and one that cannot be
        // read refuses it with nothing changed; they are replayed into its books before it is published.
        let staged = Box::pin(self.node.stage_trust(&servings))
            .await
            .map_err(invalid)?;
        let has_auth_overlay = if clear_admin_auth {
            false
        } else if let Some(store) = self.node.store() {
            has_admin_auth_overlay(store).await?
        } else {
            false
        };
        if clear_admin_auth {
            if let Some(store) = self.node.store() {
                write_admin_auth_overlay(store, None).await?;
            }
        }
        if let (Some(op), Some(store)) = (overlay, self.node.store()) {
            match op {
                OverlayOp::Save { config, providers } => {
                    write_config_overlay(store, Some((config, providers))).await?;
                }
                OverlayOp::Clear => write_config_overlay(store, None).await?,
            }
        }
        // Update process-wide metadata blocklist atomically at commit point (after all fallible steps succeed).
        busbar_host::needs::set_blocked_metadata_hosts(candidate_blocked);
        self.node.publish(servings, &staged);
        self.node.rechain(chain);
        self.node.keys().resign(signer);
        // What the data path judges by besides the servings: the role bindings, the inbound cap, Server-Timing.
        self.node.rebind(&settled.bindings());
        self.node.remint(settled.minting());
        self.node.recap(settled.max_inbound());
        self.node.retime(settled.server_timing);
        self.node.reheader(settled.route_headers);
        // Money: units sealed from now on are priced on the new rate cards; the groups are its `groups:` and the API's.
        self.node.remeter(&settled);
        self.groups.rebase(&settled.source.0);
        self.sync_overlay_caches(&settled.source.0);
        *wlock(&self.live) = Live::from_settled(&settled);
        if let Some(cat) = next_providers {
            *wlock(&self.live_providers) = cat;
        }
        if update_boot_chain {
            *wlock(&self.boot_chain) = Arc::clone(&next_admin_chain);
        }
        if clear_admin_auth {
            *wlock(&self.chain) = Arc::clone(&rlock(&self.boot_chain));
        } else if !has_auth_overlay {
            *wlock(&self.chain) = next_admin_chain;
        }
        let version = self.groups.publish();
        Ok(version)
    }

    /// Re-syncs the cached settings and hooks views from the newly applied live config text.
    fn sync_overlay_caches(&self, source: &str) {
        let parsed = yaml::from_str::<Value>(source).unwrap_or(Value::Null);
        let (settings, hooks) = overlay_caches(&parsed, &["security", "limits"]);
        *wlock(&self.root_config) = settings;
        *wlock(&self.hooks_store) = hooks;
    }

    /// Compiles and applies a mutated live config `Value` through `self.next_with`, or refuses without changing state.
    async fn apply_doc(&self, candidate: &Value, clear_admin_auth: bool) -> Result<u64, Answer> {
        if yaml::same_tree(candidate, &self.live_doc()) {
            if clear_admin_auth {
                if let Some(store) = self.node.store() {
                    write_admin_auth_overlay(store, None).await?;
                }
                *wlock(&self.chain) = Arc::clone(&rlock(&self.boot_chain));
            }
            return Ok(self.groups.publish());
        }
        let live_cat = rlock(&self.live_providers).clone();
        let disk = if live_cat.is_empty() {
            read_providers_disk(&self.providers_path)?
        } else {
            live_cat
        };
        let text = to_json(candidate);
        let persist = self.node.store().is_some() && !self.locked;
        let overlay = persist.then_some(OverlayOp::Save {
            config: &text,
            providers: (!disk.is_empty()).then_some(disk.as_str()),
        });
        match busbar_config::load::read_with(&text, &disk, self.providers_path.clone()) {
            Ok(settled) => {
                Box::pin(self.next_with(settled, clear_admin_auth, false, overlay, None)).await
            }
            Err(refusal) => Err(invalid(refusal.to_string())),
        }
    }

    /// Restores a recorded version's hook map into the live configuration.
    pub(crate) async fn restore_hooks(&self, hooks: &[(String, Value)]) -> Result<u64, Answer> {
        let mut candidate = self.live_doc();
        if let Some(root) = ensure_map(&mut candidate) {
            if hooks.is_empty() {
                root.retain(|(k, _)| k.as_str() != Some("hooks"));
            } else {
                let map = hooks
                    .iter()
                    .map(|(k, v)| (Value::Text(k.clone()), v.clone()))
                    .collect();
                root.insert_key(Value::Text("hooks".into()), Value::Map(map));
            }
        }
        Box::pin(self.apply_doc(&candidate, false)).await
    }
}

/// A configuration that does not settle: refused, nothing changed.
fn invalid(why: String) -> Answer {
    Answer::refuse(400, "invalid_config", why)
}

fn malformed_body() -> Answer {
    Answer::refuse(400, "malformed_body", "expected a JSON object")
}

pub(crate) fn overlay_caches(doc: &Value, keys: &[&str]) -> (Value, Vec<(String, Value)>) {
    let settings = keys
        .iter()
        .filter_map(|&k| doc.get(k).map(|v| (Value::Text(k.into()), v.clone())))
        .collect();
    let hooks = doc
        .map_of("hooks")
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| k.as_str().map(|n| (n.to_owned(), v.clone())))
        .collect();
    (Value::Map(settings), hooks)
}

fn split_hook_route(route: &str) -> Option<(&str, Option<&str>)> {
    let rest = route.strip_prefix("/hooks/").filter(|s| !s.is_empty())?;
    Some(
        rest.split_once('/')
            .map_or((rest, None), |(n, s)| (n, Some(s))),
    )
}

fn missing_hook(name: &str) -> Answer {
    Answer::refuse(404, "not_found", format!("hook `{name}` not found"))
}

/// rc1's list of config refusals.
fn listed(refusals: &[String]) -> String {
    format!("config errors:\n  - {}", refusals.join("\n  - "))
}

/// A configuration other than the one this node runs: refused, nothing changed.
fn changed() -> Answer {
    Answer::refuse(
        409,
        "state_conflict",
        "this engine opens its configuration at boot: a changed configuration takes effect at the next restart \
         (write it to config.yaml and restart); nothing was changed",
    )
}

/// The opened instances of the linked `images`: each transport image, and the store `source`'s `store:` section
/// names.
pub(crate) fn instances(images: &[Image], source: &str) -> Vec<Instance> {
    let mut out: Vec<Instance> = images
        .iter()
        .filter(|image| image.kind == KindCode::Transport)
        .map(|image| Instance {
            kind: "transport",
            id: image.name.clone(),
            plugin: image.name.clone(),
            version: image.version.clone(),
        })
        .collect();
    let doc = yaml::from_str::<Value>(source).unwrap_or(Value::Null);
    if let Some(store) = doc.get("store").filter(|store| store.is_mapping()) {
        let module = store.str_of("module").unwrap_or("memory");
        let image = images
            .iter()
            .find(|image| image.kind == KindCode::Store && image.answers_to(module));
        out.push(Instance {
            kind: "store",
            id: "store".to_owned(),
            plugin: image.map_or_else(|| module.to_owned(), |image| image.name.clone()),
            version: image.map(|image| image.version.clone()).unwrap_or_default(),
        });
    }
    out.sort_by(|a, b| (a.kind, &a.id).cmp(&(b.kind, &b.id)));
    out
}

/// `GET /kinds/{kind}/instances` and `GET /kinds/core/instances/routing[/views/<term>]`.
pub(crate) fn kinds(
    instances: &[Instance],
    started_at_ms: u64,
    method: &str,
    route: &str,
) -> Option<Answer> {
    if !matches!(method, "GET" | "HEAD") {
        return None;
    }
    let rv = busbar_engine::snapshot::LEGACY_TERM;
    if route == "/kinds/core/instances/routing" {
        return Some(Answer::new(
            200,
            format!(
                r#"{{"id":"routing","name":"routing","kind":"core","state":{{"status":"ok","since":{},"reason":null}},"views":[{}]}}"#,
                started_at_ms / 1000,
                quote(rv)
            ),
        ));
    }
    if route.strip_prefix("/kinds/core/instances/routing/views/") == Some(rv) {
        return Some(Answer::new(200, r#"{"items":[],"next_cursor":null}"#));
    }
    let kind = route.strip_prefix("/kinds/")?.strip_suffix("/instances")?;
    if !matches!(kind, "transport" | "store") {
        return Some(Answer::refuse(
            404,
            "unknown_resource",
            format!("kind `{kind}` not found"),
        ));
    }
    let rows: Vec<String> = instances
            .iter()
            .filter(|i| i.kind == kind)
            .map(|inst| {
                let rev = hex(&busbar_crypto::sha256(format!("{kind}\n{kind}\n{}\n{}", inst.id, inst.version).as_bytes()));
                let ver = if inst.version.is_empty() { "null".to_owned() } else { quote(&inst.version) };
                let (id, etag) = (quote(&inst.id), quote(&format!("\"{}\"", rev.get(..32).unwrap_or_default())));
                format!(
                    r#"{{"id":{id},"name":{id},"plugin":{{"name":{},"version":{ver},"publisher":null,"key_fingerprint":null}},"state":{{"status":"ok","since":{},"reason":null}},"labels":{{}},"etag":{etag}}}"#,
                    quote(&inst.plugin),
                    started_at_ms / 1000,
                )
            })
            .collect();
    Some(Answer::new(
        200,
        format!(r#"{{"items":[{}],"next_cursor":null}}"#, rows.join(",")),
    ))
}

/// rc1's `NO_WRITABLE_OVERLAY_MSG` refusal for `config.locked: true`.
pub(crate) fn locked_refusal() -> Answer {
    Answer::refuse(
        400,
        "config_locked",
        "config mutation refused: this busbar has no writable Store-backed config overlay (the config is locked, or it names no `store:`); edit config.yaml and reload",
    )
}

/// Deep-merges mapping `patch` into `target`.
fn merge_value(target: &mut Value, patch: &Value) {
    let (Some(dst), Some(src)) = (target.as_mapping_mut(), patch.as_mapping()) else {
        *target = patch.clone();
        return;
    };
    for (k, v) in src {
        if let Some(name) = k.as_str() {
            match dst.get_key_mut(name) {
                Some(ex) if ex.is_mapping() && v.is_mapping() => merge_value(ex, v),
                Some(ex) => *ex = v.clone(),
                None => {
                    dst.insert_key(k.clone(), v.clone());
                }
            }
        }
    }
}

impl Admin {
    /// `GET /config/settings`: live root settings JSON.
    pub(crate) fn get_settings(&self) -> Answer {
        Answer::new(200, to_json(&rlock(&self.root_config)))
    }

    pub(crate) async fn put_settings(&self, body: &[u8]) -> Answer {
        let Some(patch) = object(body) else {
            return malformed_body();
        };
        let mut candidate = self.live_doc();
        ensure_map(&mut candidate);
        merge_value(&mut candidate, &patch);
        let version = match Box::pin(self.apply_doc(&candidate, false)).await {
            Ok(v) => v,
            Err(refused) => return refused,
        };
        let out = to_json(&rlock(&self.root_config));
        Answer::new(
            200,
            format!(r#"{{"applied":true,"config_version":{version},"settings":{out}}}"#),
        )
        .tagged(self.etag())
    }

    pub(crate) fn validate_config(&self, body: &[u8]) -> Answer {
        let Some(doc) = object(body) else {
            return malformed_body();
        };
        let Some(config) = doc.get("config").filter(|v| v.is_mapping()) else {
            return Answer::refuse(400, "malformed_body", "missing field `config`");
        };
        if config.get("config_version").is_none() {
            return invalid("config.yaml: missing required `config_version: 1`".into());
        }
        let catalog = match doc.get("providers") {
            Some(p) if p.is_mapping() => to_json(p),
            Some(_) => {
                return Answer::refuse(400, "malformed_body", "`providers` must be a JSON object")
            }
            None => match read_providers_disk(&self.providers_path) {
                Ok(d) => d,
                Err(e) => return e,
            },
        };
        match busbar_config::load::read_with(
            &to_json(config),
            &catalog,
            self.providers_path.clone(),
        ) {
            Ok(s) if !s.unset.is_empty() => invalid(format!(
                "config.yaml: unset environment variable: {}",
                s.unset.first().map_or("", String::as_str)
            )),
            Ok(s) if s.refusals.is_empty() => Answer::new(200, r#"{"valid":true}"#),
            Ok(s) => invalid(listed(&s.refusals)),
            Err(r) => invalid(r.to_string()),
        }
    }

    fn live_doc(&self) -> Value {
        yaml::from_str::<Value>(&self.live().source.0).unwrap_or(Value::Null)
    }

    async fn apply_hook_change(
        &self,
        status: u16,
        name: &str,
        deleted: bool,
        doc: &Value,
    ) -> Answer {
        let version = match Box::pin(self.apply_doc(doc, false)).await {
            Ok(v) => v,
            Err(refused) => {
                if refused.status == 400 {
                    if let Some((_, text)) = refused.refusal {
                        let q = quote(&text);
                        return Answer::refuse_details(
                            400,
                            "hook_no_ack",
                            text,
                            format!(r#"{{"text":{q}}}"#),
                        );
                    }
                }
                return refused;
            }
        };
        if deleted {
            return Answer::new(204, "").tagged(self.etag());
        }
        let q = quote(name);
        Answer::new(
            status,
            format!(r#"{{"name":{q},"applied":true,"config_version":{version}}}"#),
        )
        .tagged(self.etag())
    }

    fn is_base_file_hook(&self, name: &str) -> bool {
        let disk = self
            .files
            .as_ref()
            .and_then(|(p, _)| std::fs::read_to_string(p).ok());
        yaml::from_str::<Value>(disk.as_deref().unwrap_or(&self.boot_source))
            .ok()
            .and_then(|d| {
                d.map_of("hooks")
                    .map(|m| m.iter().any(|(k, _)| k.as_str() == Some(name)))
            })
            .unwrap_or(false)
    }

    fn cleared_answer(&self, section: &str, changed: bool, version: u64) -> Answer {
        let q = quote(section);
        Answer::new(
            200,
            format!(
                r#"{{"cleared":{changed},"changed":{changed},"section":{q},"config_version":{version}}}"#
            ),
        )
        .tagged(self.etag())
    }

    fn base_defined_hook(name: &str) -> Answer {
        Answer::conflict(
            "base_defined",
            format!("hook `{name}` is defined in the base config file"),
        )
    }

    /// `POST /hooks`: registers one runtime hook `{ name, config }` and applies it live.
    pub(crate) async fn post_hook(&self, body: &[u8]) -> Answer {
        let Some(doc) = object(body) else {
            return malformed_body();
        };
        let Some(name) = doc.str_of("name").filter(|s| !s.is_empty()) else {
            return Answer::refuse(400, "malformed_body", "missing field `name`");
        };
        if self.is_base_file_hook(name) {
            return Self::base_defined_hook(name);
        }
        let Some(cfg) = doc.get("config").filter(|v| v.is_mapping()) else {
            return Answer::refuse(400, "malformed_body", "missing field `config`");
        };
        let mut candidate = self.live_doc();
        set_hook_in_doc(&mut candidate, name, cfg.clone());
        self.apply_hook_change(201, name, false, &candidate).await
    }

    /// Async mutating hook routes (`PUT /hooks/{name}`, `DELETE /hooks/{name}`, `PATCH /hooks/{name}/settings`).
    async fn mutate_hook(&self, method: &str, route: &str, body: &[u8]) -> Option<Answer> {
        let (name, sub) = split_hook_route(route)?;
        if matches!(
            (method, sub),
            ("PUT" | "DELETE", None) | ("PATCH", Some("settings"))
        ) && self.is_base_file_hook(name)
        {
            return Some(Self::base_defined_hook(name));
        }
        let bad_obj = |k: &str| {
            Answer::refuse(
                400,
                "malformed_body",
                format!("`{k}` must be a JSON object"),
            )
        };
        let mut candidate = self.live_doc();
        let (status, deleted) = match (method, sub) {
            ("PUT", None) => {
                let Some(raw) = object(body) else {
                    return Some(malformed_body());
                };
                let cfg = match raw.get("config") {
                    Some(v) if v.is_mapping() => v.clone(),
                    Some(_) => return Some(bad_obj("config")),
                    None => raw,
                };
                set_hook_in_doc(&mut candidate, name, cfg);
                (200, false)
            }
            ("DELETE", None) => {
                if !remove_hook_in_doc(&mut candidate, name) {
                    return Some(missing_hook(name));
                }
                (204, true)
            }
            ("PATCH", Some("settings")) => {
                let Some(patch) = object(body) else {
                    return Some(malformed_body());
                };
                let (replace, inner) = match patch.get("settings") {
                    Some(v) if v.is_mapping() => (true, v),
                    Some(_) => return Some(bad_obj("settings")),
                    None => (false, &patch),
                };
                if !patch_hook_settings_in_doc(&mut candidate, name, inner, replace) {
                    return Some(missing_hook(name));
                }
                (200, false)
            }
            _ => return None,
        };
        Some(
            self.apply_hook_change(status, name, deleted, &candidate)
                .await,
        )
    }

    async fn delete_overlay(&self, section: &str, request: &Request) -> Answer {
        match section {
            "root" | "hooks" => {
                let boot_chain = Arc::clone(&rlock(&self.boot_chain));
                let chain_changed = section == "root" && names(&self.chain()) != names(&boot_chain);
                if chain_changed && !self.allows_full_caller(&boot_chain, request) {
                    return Answer::conflict(
                        "lockout_self",
                        "restoring config.yaml's admin_auth chain would not grant THIS caller full scope — refusing to lock you out",
                    );
                }
                let store_has_auth = match (section, self.node.store()) {
                    ("root", Some(store)) => match has_admin_auth_overlay(store).await {
                        Ok(has) => has,
                        Err(refused) => return refused,
                    },
                    _ => false,
                };
                let auth_changed = chain_changed || store_has_auth;
                let (boot, live_doc) = (
                    yaml::from_str::<Value>(&self.boot_source).unwrap_or(Value::Null),
                    self.live_doc(),
                );
                let mut candidate = live_doc.clone();
                let keys: &[&str] = if section == "root" {
                    &["security", "limits"]
                } else {
                    &["hooks"]
                };
                if let Some(map) = candidate.as_mapping_mut() {
                    for &key in keys {
                        match boot.get(key) {
                            Some(v) => {
                                map.insert_key(Value::Text(key.into()), v.clone());
                            }
                            None => map.retain(|(k, _)| k.as_str() != Some(key)),
                        }
                    }
                }
                if yaml::same_tree(&candidate, &live_doc) && !auth_changed {
                    return self.cleared_answer(section, false, self.groups.generation());
                }
                match Box::pin(self.apply_doc(&candidate, auth_changed)).await {
                    Ok(v) => self.cleared_answer(section, true, v),
                    Err(refused) => refused,
                }
            }
            "config" => {
                let had_overlay = match self.node.store() {
                    Some(store) => match has_overlay_key(store, b"config").await {
                        Ok(v) => v,
                        Err(refused) => return refused,
                    },
                    None => false,
                };
                let disk = match read_providers_disk(&self.providers_path) {
                    Ok(d) => d,
                    Err(refused) => return refused,
                };
                let live_cat = rlock(&self.live_providers).clone();
                let same_cat = same_catalog(&disk, &live_cat);
                let boot = yaml::from_str::<Value>(&self.boot_source).unwrap_or(Value::Null);
                let live_doc = self.live_doc();
                if yaml::same_tree(&boot, &live_doc) && same_cat {
                    if !had_overlay {
                        return self.cleared_answer(section, false, self.groups.generation());
                    }
                    if let Some(store) = self.node.store() {
                        if let Err(refused) = write_config_overlay(store, None).await {
                            return refused;
                        }
                    }
                    return self.cleared_answer(section, true, self.groups.publish());
                }
                let clear_op = had_overlay.then_some(OverlayOp::Clear);
                match busbar_config::load::read_with(
                    &self.boot_source,
                    &disk,
                    self.providers_path.clone(),
                ) {
                    Ok(settled) => {
                        match Box::pin(self.next_with(settled, false, false, clear_op, Some(disk)))
                            .await
                        {
                            Ok(v) => self.cleared_answer(section, true, v),
                            Err(refused) => refused,
                        }
                    }
                    Err(refusal) => invalid(refusal.to_string()),
                }
            }
            "groups" => {
                let changed = self.groups.clear_overlay(&self.live().source.0);
                let v = if changed {
                    self.groups.publish()
                } else {
                    self.groups.generation()
                };
                self.cleared_answer(section, changed, v)
            }
            _ => Answer::refuse(
                404,
                "unknown_resource",
                format!("overlay section `{section}` not found"),
            ),
        }
    }

    /// Read-only `/hooks/{name}` and sub-resources (`/health`, `/schema`, `/status`).
    pub(crate) fn route_hooks(&self, method: &str, route: &str, _body: &[u8]) -> Option<Answer> {
        let (name, sub) = split_hook_route(route)?;
        if !matches!(method, "GET" | "HEAD")
            || !matches!(sub, None | Some("health" | "status" | "schema"))
        {
            return None;
        }
        let store = rlock(&self.hooks_store);
        let Some((_, cfg)) = store.iter().find(|(n, _)| n == name) else {
            return Some(missing_hook(name));
        };
        let module = cfg
            .get("module")
            .or_else(|| cfg.get("plugin"))
            .and_then(Value::as_str)
            .unwrap_or("");
        Some(match sub {
            None => Answer::new(200, hook_item_json(name, cfg)),
            Some("health") => {
                let admitted = module.is_empty()
                    || self
                        .hook_plugins
                        .iter()
                        .any(|p| p == module || p.ends_with(module));
                let status = if admitted { "ok" } else { "degraded" };
                Answer::new(
                    200,
                    format!(
                        r#"{{"name":{},"module":{},"healthy":{admitted},"status":{}}}"#,
                        quote(name),
                        quote(module),
                        quote(status),
                    ),
                )
            }
            Some("status") => {
                let on_error = cfg.str_of("on_error").unwrap_or("default");
                Answer::new(
                    200,
                    format!(
                        r#"{{"name":{},"module":{},"configured":true,"on_error":{},"settings_keys":[{}]}}"#,
                        quote(name),
                        quote(module),
                        quote(on_error),
                        settings_keys_json(cfg),
                    ),
                )
            }
            Some("schema") => self
                .hook_schemas
                .iter()
                .find(|(n, _)| n == name || (!module.is_empty() && n == module))
                .map_or_else(
                    || {
                        Answer::refuse(
                            501,
                            "not_implemented",
                            format!("hook `{name}` does not expose a configuration schema"),
                        )
                    },
                    |(_, schema)| Answer::new(200, schema.clone()),
                ),
            _ => return None,
        })
    }

    pub(crate) fn route_overlay_and_plugins(
        &self,
        method: &str,
        route: &str,
        body: &[u8],
    ) -> Option<Answer> {
        match (method, route) {
            ("GET" | "HEAD", "/plugins") => {
                let items: Vec<String> = self
                    .loaded_plugins
                    .iter()
                    .map(crate::LoadedPlugin::json)
                    .collect();
                Some(Answer::new(
                    200,
                    format!(r#"{{"items":[{}]}}"#, items.join(",")),
                ))
            }
            ("POST", "/plugins" | "/plugins/inspect") => Some(if object(body).is_none() {
                malformed_body()
            } else {
                Answer::refuse(400, "plugins_disabled", "plugin staging is disabled")
            }),
            ("POST", "/plugins/reload" | "/plugins/rollback") => Some(Answer::refuse(
                501,
                "not_implemented",
                "live plugin reload/rollback is not supported; update the plugins directory and restart busbar",
            )),
            _ => {
                let rest = route.strip_prefix("/plugins/")?;
                let file = match method {
                    "DELETE" => Some(rest),
                    "GET" | "HEAD" => rest.strip_suffix("/schema"),
                    _ => None,
                }
                .filter(|f| !f.is_empty() && !f.contains('/'))?;
                Some(Answer::refuse(
                    404,
                    "not_found",
                    format!("plugin `{file}` not found"),
                ))
            }
        }
    }

    /// `POST /config/apply` and `/config/reload` for `who`, off the synchronous route table: a generation's kept
    /// trust rulings are read from the store before it is published. `None`: not one of the two.
    pub(crate) async fn config_write(
        &self,
        who: &Who,
        method: &str,
        route: &str,
        request: &Request,
    ) -> Option<Answer> {
        let overlay = route
            .strip_prefix("/overlay/")
            .filter(|s| method == "DELETE" && !s.is_empty() && !s.contains('/'));
        let (action, summary, honors_lock) = match (method, route) {
            ("POST", "/config/apply") => ("config.apply", "config.apply (request body)", true),
            ("POST", "/config/reload") => ("config.reload", "config.reload (from disk)", false),
            ("POST", "/config/rollback") => ("config.rollback", "config.rollback", true),
            ("PUT", "/admin-auth") => ("auth.admin_chain_put", "auth.admin_chain_put", true),
            ("PUT", "/config/settings") => ("config.settings_put", "config.settings_put", true),
            ("POST", "/hooks") => ("hook.create", "hook.create", true),
            ("PUT" | "DELETE" | "PATCH", r) if r.starts_with("/hooks/") => {
                ("hook.update", "hook.update", true)
            }
            _ if overlay.is_some() => ("overlay.clear", "overlay.clear", true),
            _ => return None,
        };
        if who.scope != "full" {
            return Some(Answer::new(403, ""));
        }
        if honors_lock && self.locked {
            return Some(locked_refusal());
        }
        let _serial = self.admin_auth_lock.lock().await;
        if let Err(refused) = self.precondition(Records::new(&request.head)) {
            return Some(refused);
        }
        let before_gen = self.groups.generation();
        let answer = if let Some(sec) = overlay {
            Box::pin(self.delete_overlay(sec, request)).await
        } else {
            match (method, route) {
                ("POST", "/config/apply") => Box::pin(self.apply(&request.body)).await,
                ("POST", "/config/reload") => Box::pin(self.reload()).await,
                ("POST", "/config/rollback") => {
                    return Some(Box::pin(self.rollback(who, &request.body)).await)
                }
                ("PUT", "/admin-auth") => Box::pin(self.put_admin_auth(request)).await,
                ("PUT", "/config/settings") => Box::pin(self.put_settings(&request.body)).await,
                ("POST", "/hooks") => Box::pin(self.post_hook(&request.body)).await,
                _ => Box::pin(self.mutate_hook(method, route, &request.body)).await?,
            }
        };
        let outcome = if answer.status < 300 {
            "applied"
        } else {
            "rejected"
        };
        self.node
            .ledger()
            .admin(action, route, outcome, &who.principal);
        Some(if self.groups.generation() != before_gen {
            self.recorded(who, answer, summary)
        } else {
            answer
        })
    }
}

fn overlay_scope() -> Result<busbar_engine::store::Scope, Answer> {
    busbar_engine::store::Scope::host_private("admin-overlay").map_err(|_| {
        Answer::refuse(
            500,
            "store_unavailable",
            "invalid admin overlay store scope",
        )
    })
}

async fn has_overlay_key(
    store: &busbar_engine::store::CoreStore,
    key: &[u8],
) -> Result<bool, Answer> {
    let scope = overlay_scope()?;
    store
        .get(&scope, "overlay", key)
        .await
        .map(|v| v.is_some())
        .map_err(|e| {
            Answer::refuse(
                503,
                "store_unavailable",
                format!("cannot read overlay key: {e:?}"),
            )
        })
}

async fn has_admin_auth_overlay(store: &busbar_engine::store::CoreStore) -> Result<bool, Answer> {
    has_overlay_key(store, b"admin_auth").await
}

async fn write_overlay(
    store: &busbar_engine::store::CoreStore,
    entries: &[(&[u8], Option<&[u8]>)],
) -> Result<(), Answer> {
    let scope = overlay_scope()?;
    let ops: Vec<_> = entries
        .iter()
        .map(|&(key, val)| match val {
            Some(value) => busbar_engine::store::Op::Put {
                scope: &scope,
                schema: "overlay",
                key,
                value,
            },
            None => busbar_engine::store::Op::Delete {
                scope: &scope,
                schema: "overlay",
                key,
            },
        })
        .collect();
    store.commit(&ops).await.map(|_| ()).map_err(|e| {
        Answer::refuse(
            503,
            "store_unavailable",
            format!("failed to update overlay: {e:?}"),
        )
    })
}

enum OverlayOp<'a> {
    Save {
        config: &'a str,
        providers: Option<&'a str>,
    },
    Clear,
}

async fn write_config_overlay(
    store: &busbar_engine::store::CoreStore,
    value: Option<(&str, Option<&str>)>,
) -> Result<(), Answer> {
    let encoded = value.map(|(cfg, prov)| {
        let p = prov.map_or_else(|| "null".to_owned(), quote);
        format!(
            r#"{{"__busbar_overlay_bundle":1,"config":{},"providers":{p}}}"#,
            quote(cfg)
        )
        .into_bytes()
    });
    write_overlay(
        store,
        &[(b"config", encoded.as_deref()), (b"providers", None)],
    )
    .await
}

async fn write_admin_auth_overlay(
    store: &busbar_engine::store::CoreStore,
    value: Option<&[u8]>,
) -> Result<(), Answer> {
    write_overlay(store, &[(b"admin_auth", value)]).await
}

fn hooks_map_mut(doc: &mut Value) -> Option<&mut Vec<(Value, Value)>> {
    doc.as_mapping_mut()
        .and_then(|r| r.get_key_mut("hooks"))
        .and_then(Value::as_mapping_mut)
}

fn ensure_map(v: &mut Value) -> Option<&mut Vec<(Value, Value)>> {
    if !v.is_mapping() {
        *v = Value::Map(Vec::new());
    }
    v.as_mapping_mut()
}

fn set_hook_in_doc(doc: &mut Value, name: &str, cfg: Value) {
    if let Some(root) = ensure_map(doc) {
        let hooks = root.entry_or_insert_with("hooks", || Value::Map(Vec::new()));
        if let Some(map) = ensure_map(hooks) {
            map.insert_key(Value::Text(name.to_owned()), cfg);
        }
    }
}

fn remove_hook_in_doc(doc: &mut Value, name: &str) -> bool {
    let Some(map) = hooks_map_mut(doc) else {
        return false;
    };
    let before = map.len();
    map.retain(|(k, _)| k.as_str() != Some(name));
    map.len() != before
}

fn patch_hook_settings_in_doc(doc: &mut Value, name: &str, patch: &Value, replace: bool) -> bool {
    let Some(map) = hooks_map_mut(doc)
        .and_then(|m| m.get_key_mut(name))
        .and_then(Value::as_mapping_mut)
    else {
        return false;
    };
    let settings = map.entry_or_insert_with("settings", || Value::Map(Vec::new()));
    if replace {
        *settings = patch.clone();
    } else {
        merge_value(settings, patch);
    }
    true
}

fn settings_keys_json(cfg: &Value) -> String {
    let mut keys: Vec<&str> = cfg
        .map_of("settings")
        .map(|m| m.iter().filter_map(|(k, _)| k.as_str()).collect())
        .unwrap_or_default();
    keys.sort_unstable();
    keys.into_iter().map(quote).collect::<Vec<_>>().join(",")
}

/// Renders one hook admin read item, redacting `config.settings` values and listing sorted `settings_keys`.
pub(crate) fn hook_item_json(name: &str, cfg: &Value) -> String {
    let mut redacted = cfg.clone();
    if let Some(map) = redacted.as_mapping_mut() {
        map.retain(|(k, _)| k.as_str() != Some("settings"));
    }
    format!(
        r#"{{"name":{},"settings_keys":[{}],"config":{}}}"#,
        quote(name),
        settings_keys_json(cfg),
        to_json(&redacted)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_listing_names_each_instance_by_its_image() {
        let instances = vec![
            Instance {
                kind: "store",
                id: "store".into(),
                plugin: "busbar-store-memory".into(),
                version: "1.6.0".into(),
            },
            Instance {
                kind: "transport",
                id: "busbar-transport-http".into(),
                plugin: "busbar-transport-http".into(),
                version: "1.6.0".into(),
            },
        ];
        let listed =
            kinds(&instances, 7_000, "GET", "/kinds/transport/instances").expect("a kinds route");
        assert_eq!(listed.status, 200);
        assert!(
            listed.body.contains(r#""id":"busbar-transport-http""#),
            "{}",
            listed.body
        );
        assert!(
            !listed.body.contains("busbar-store-memory"),
            "{}",
            listed.body
        );
        let stores =
            kinds(&instances, 7_000, "GET", "/kinds/store/instances").expect("a kinds route");
        assert!(
            stores.body.contains(r#""name":"busbar-store-memory""#),
            "{}",
            stores.body
        );
        assert!(stores.body.contains(r#""since":7,"#), "{}", stores.body);
        assert_eq!(
            kinds(&instances, 0, "GET", "/kinds/nope/instances").map(|a| a.status),
            Some(404)
        );
        assert!(kinds(&instances, 0, "GET", "/keys").is_none());
    }

    #[test]
    fn chain_names_follow_the_chain() {
        assert_eq!(
            names(&Chain(vec![Link::Keys, Link::Anonymous])),
            ["keys", "anonymous"]
        );
        assert_eq!(
            strings(&[String::from("a"), String::from("b\"")]),
            r#"["a","b\""]"#
        );
    }
}
