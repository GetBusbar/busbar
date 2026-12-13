// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin chain's routes (`GET`/`PUT /admin-auth`, rc1's lock-out guard), the configuration routes (`POST
//! /config/apply` and `/config/reload`) and the instance listing (`GET /kinds/{kind}/instances`).
//!
//! An apply or reload publishes the next generation: the configuration it runs as it is; a changed one judged,
//! opened and compiled as boot does (the core's [`crate::Rebuild`]) and its plane servings swapped in whole, or
//! refused with nothing changed.

use std::fmt::Write as _;
use std::sync::Arc;

use busbar_engine::{Chain, Link};
use busbar_host::carriers::Request;
use busbar_host::Image;
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::records::Records;
use busbar_plugin_sdk::yaml::{self, prelude::*};

use crate::{configured, hex, object, quote, rlock, wlock, Admin, Answer, Instance, Live, Who};

/// The built-in key verifier's chain name.
const KEYS: &str = "keys";

/// Loads a persisted `PUT /admin-auth` overlay from the configured store on boot, rebuilding the admin chain
/// against the admitted `verifiers`. Returns `None` if no overlay is stored or any name no longer resolves.
pub(crate) fn load_persisted_admin_auth(
    node: &busbar_engine::Node,
    verifiers: &[crate::Verifier],
) -> Option<Chain> {
    let store = Arc::clone(node.store()?);
    let loaded = std::thread::spawn(move || {
        let rt = busbar_host::rt::current_thread()
            .map_err(|e| format!("admin-auth boot runtime: {e}"))?;
        rt.block_on(async move {
            let scope = busbar_engine::store::Scope::host_private("admin-overlay")
                .map_err(|e| format!("admin-auth boot scope: {e:?}"))?;
            store
                .get(&scope, "overlay", b"admin_auth")
                .await
                .map_err(|e| format!("admin-auth boot read: {e:?}"))
        })
    })
    .join();
    let warn = |why: &str| {
        eprintln!("busbar: warning: persisted admin-auth {why}; using config.yaml admin chain");
        None
    };
    let raw = match loaded {
        Ok(Ok(Some(raw))) => raw,
        Ok(Ok(None)) => return None,
        Ok(Err(why)) => return warn(&format!("overlay load failed ({why})")),
        Err(_) => return warn("boot loader panicked"),
    };
    let seq = std::str::from_utf8(raw.as_slice())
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

    /// `PUT /admin-auth`: `{"admin_auth": [names]}` replaces the admin chain. An empty chain, a name no admitted
    /// auth plugin answers (and not `keys`), and a chain that would not grant the caller full scope are refused.
    pub(crate) async fn put_admin_auth(&self, request: &Request) -> Answer {
        let invalid =
            |why: &str| Answer::refuse(400, "malformed_body", format!("invalid body: {why}"));
        let Some(doc) = object(&request.body) else {
            return invalid("expected a JSON object");
        };
        let mut asked = None;
        for (key, value) in doc.as_mapping().into_iter().flatten() {
            match key.as_str().unwrap_or_default() {
                "admin_auth" => {
                    let Some(items) = value.as_sequence() else {
                        return invalid("invalid type for `admin_auth`: expected a sequence");
                    };
                    let Some(names) = items
                        .iter()
                        .map(|i| i.as_str().map(str::to_owned))
                        .collect::<Option<Vec<_>>>()
                    else {
                        return invalid("invalid type for `admin_auth`: expected a string");
                    };
                    asked = Some(names);
                }
                other => {
                    return invalid(&format!("unknown field `{other}`, expected `admin_auth`"))
                }
            }
        }
        let Some(asked) = asked else {
            return invalid("missing field `admin_auth`");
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
        let outcome = candidate.authenticate(Records::new(&request.head), self.node.keys());
        if Who::of(outcome, self.node.keys()).is_none_or(|who| who.scope != "full") {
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
        Answer::new(
            200,
            format!(
                r#"{{"configured":true,"modules":{serialized},"applied":true,"config_version":{version},"note":"stored in the config overlay: kept across every config change, reload and restart; DELETE /api/v1/admin/overlay/root returns to config.yaml's auth.admin_auth"}}"#
            ),
        )
        .tagged(self.etag())
    }

    /// `POST /config/apply`: `{config, providers?}`, the documents as JSON (no `providers`: the library file in
    /// force). The configuration this node runs is applied as the next generation; a changed one is judged, opened
    /// and compiled as boot does and swapped in whole, or refused with nothing changed.
    pub(crate) async fn apply(&self, body: &[u8]) -> Answer {
        let malformed =
            |why: &str| Answer::bad("malformed_body", format!("malformed config body: {why}"));
        let Some(doc) = object(body) else {
            return malformed("expected a JSON object");
        };
        let (mut config, mut providers) = (None, None);
        for (key, value) in doc.as_mapping().into_iter().flatten() {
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
        let running = self.live_doc();
        let disk = std::fs::read_to_string(&self.providers_path).unwrap_or_default();
        let same = yaml::same_tree(config, &running)
            && providers.is_none_or(|p| {
                yaml::from_str::<Value>(&disk).is_ok_and(|d| yaml::same_tree(p, &d))
            });
        let version = if same {
            self.groups.publish()
        } else {
            let (text, catalog) = (to_json(config), providers.map_or(disk, to_json));
            match busbar_config::load::read_with(&text, &catalog, self.providers_path.clone()) {
                Ok(settled) => match Box::pin(self.next(settled)).await {
                    Ok(version) => version,
                    Err(refused) => return refused,
                },
                Err(refusal) => return invalid(refusal.to_string()),
            }
        };
        Answer::new(
            200,
            format!(
                r#"{{"applied":true,"config_version":{version},"note":"live until the next reload/restart returns to disk truth; persist by updating config.yaml"}}"#
            ),
        )
        .tagged(self.etag())
    }

    /// `POST /config/reload`: the files read again, as boot reads them, and published as [`Admin::apply`] does.
    pub(crate) async fn reload(&self) -> Answer {
        let Some((path, providers)) = &self.files else {
            return Answer::refuse(
                400,
                "no_disk_base",
                "this busbar was started without config files (ephemeral mode); there is nothing to reload",
            );
        };
        let read = match busbar_config::load_as(path, providers.as_deref(), self.config_only) {
            Ok(read) => read,
            Err(refusal) => return invalid(refusal.to_string()),
        };
        let same = {
            let live = self.live();
            read.source == live.source && read.providers == live.providers
        };
        let version = if same && read.unset.is_empty() && read.refusals.is_empty() {
            self.groups.publish()
        } else {
            match Box::pin(self.next(read)).await {
                Ok(version) => version,
                Err(refused) => return refused,
            }
        };
        let body = format!(r#"{{"reloaded":true,"config_version":{version}}}"#);
        Answer::new(200, body).tagged(self.etag())
    }

    /// Publishes `settled` as the generation in force: the plane servings it compiles are swapped in whole and it
    /// becomes the configuration `GET /config` reads. Refused with nothing changed when it does not settle, the
    /// rebuild refuses it, or this node cannot rebuild.
    async fn next(&self, settled: busbar_config::Settled) -> Result<u64, Answer> {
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
        let candidate_blocked = crate::blocked_hosts(&settled.source.0).unwrap_or_default();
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
        // Update process-wide metadata blocklist atomically at commit point (after async stage_trust succeeds).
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
        *wlock(&self.live) = Live {
            configured: configured(&settled),
            telemetry_disabled: !settled.telemetry_enabled(),
            source: settled.source,
            providers: settled.providers,
        };
        Ok(self.groups.publish())
    }

    /// Re-syncs the cached settings and hooks views from the newly applied live config text.
    fn sync_overlay_caches(&self, source: &str) {
        let parsed = yaml::from_str::<Value>(source).unwrap_or(Value::Null);
        let (settings, hooks) = overlay_caches(&parsed, &["security", "limits"]);
        *wlock(&self.root_config) = settings;
        *wlock(&self.hooks_store) = hooks;
    }

    /// Compiles and applies a mutated live config `Value` through `self.next`, or refuses without changing state.
    async fn apply_doc(&self, candidate: &Value) -> Result<u64, Answer> {
        if yaml::same_tree(candidate, &self.live_doc()) {
            return Ok(self.groups.publish());
        }
        let (text, disk) = (
            to_json(candidate),
            std::fs::read_to_string(&self.providers_path).unwrap_or_default(),
        );
        match busbar_config::load::read_with(&text, &disk, self.providers_path.clone()) {
            Ok(settled) => Box::pin(self.next(settled)).await,
            Err(refusal) => Err(invalid(refusal.to_string())),
        }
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
        .get("hooks")
        .and_then(Value::as_mapping)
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
        let module = store
            .get("module")
            .and_then(Value::as_str)
            .unwrap_or("memory");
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
    let routing_view = busbar_engine::snapshot::LEGACY_TERM;
    if route == "/kinds/core/instances/routing" {
        return Some(Answer::new(
            200,
            format!(
                r#"{{"id":"routing","name":"routing","kind":"core","state":{{"status":"ok","since":{},"reason":null}},"views":[{}]}}"#,
                started_at_ms / 1000,
                quote(routing_view)
            ),
        ));
    }
    if route
        .strip_prefix("/kinds/core/instances/routing/views/")
        .is_some_and(|v| v == routing_view)
    {
        return Some(Answer::new(
            200,
            r#"{"items":[],"next_cursor":null}"#.to_owned(),
        ));
    }
    let kind = route.strip_prefix("/kinds/")?.strip_suffix("/instances")?;
    if !matches!(kind, "transport" | "store") {
        return Some(Answer::refuse(
            404,
            "unknown_resource",
            format!("kind `{kind}` not found"),
        ));
    }
    let mut rows = Vec::new();
    for instance in instances.iter().filter(|instance| instance.kind == kind) {
        let revision = hex(&busbar_crypto::sha256(
            format!("{kind}\n{kind}\n{}\n{}", instance.id, instance.version).as_bytes(),
        ));
        let mut row = String::with_capacity(256);
        let _ = write!(
            row,
            r#"{{"id":{id},"name":{id},"plugin":{{"name":{},"version":{},"publisher":null,"key_fingerprint":null}},"state":{{"status":"ok","since":{},"reason":null}},"labels":{{}},"etag":{}}}"#,
            quote(&instance.plugin),
            if instance.version.is_empty() {
                "null".to_owned()
            } else {
                quote(&instance.version)
            },
            started_at_ms / 1000,
            quote(&format!("\"{}\"", revision.get(..32).unwrap_or_default())),
            id = quote(&instance.id),
        );
        rows.push(row);
    }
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
    if let (Some(dst), Some(src)) = (target.as_mapping_mut(), patch.as_mapping()) {
        for (k, v) in src {
            if let Some(name) = k.as_str() {
                if let Some(existing) = dst.get_key_mut(name) {
                    if existing.is_mapping() && v.is_mapping() {
                        merge_value(existing, v);
                    } else {
                        *existing = v.clone();
                    }
                } else {
                    dst.insert_key(k.clone(), v.clone());
                }
            }
        }
    } else {
        *target = patch.clone();
    }
}

impl Admin {
    /// `GET /config/settings`: live root settings JSON.
    pub(crate) fn get_settings(&self) -> Answer {
        Answer::new(200, to_json(&rlock(&self.root_config)))
    }

    /// `PUT /config/settings`: merges live root settings into the running config and applies live via `next`.
    pub(crate) async fn put_settings(&self, body: &[u8]) -> Answer {
        let Some(patch) = object(body) else {
            return malformed_body();
        };
        let mut candidate = self.live_doc();
        ensure_map(&mut candidate);
        merge_value(&mut candidate, &patch);
        let version = match Box::pin(self.apply_doc(&candidate)).await {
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

    /// `POST /config/validate`: validates a candidate configuration JSON object without applying it.
    pub(crate) fn validate_config(&self, body: &[u8]) -> Answer {
        let Some(doc) = object(body) else {
            return malformed_body();
        };
        let Some(config) = doc.get("config").filter(|v| v.is_mapping()) else {
            return Answer::refuse(400, "malformed_body", "missing field `config`");
        };
        let text = to_json(config);
        let disk = std::fs::read_to_string(&self.providers_path).unwrap_or_default();
        match busbar_config::load::read_with(&text, &disk, self.providers_path.clone()) {
            Ok(settled) if !settled.unset.is_empty() => invalid(format!(
                "config.yaml: unset environment variable: {}",
                settled.unset.first().map_or("", String::as_str)
            )),
            Ok(settled) if settled.refusals.is_empty() => Answer::new(200, r#"{"valid":true}"#),
            Ok(settled) => invalid(listed(&settled.refusals)),
            Err(refusal) => invalid(refusal.to_string()),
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
        let version = match Box::pin(self.apply_doc(doc)).await {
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
        let body = format!(r#"{{"name":{q},"applied":true,"config_version":{version}}}"#);
        Answer::new(status, body).tagged(self.etag())
    }

    fn is_base_file_hook(&self, name: &str) -> bool {
        let disk = self
            .files
            .as_ref()
            .and_then(|(path, _)| std::fs::read_to_string(path).ok());
        let base = disk.as_deref().unwrap_or(&self.boot_source);
        yaml::from_str::<Value>(base)
            .ok()
            .and_then(|doc| {
                doc.get("hooks")?
                    .as_mapping()
                    .map(|m| m.iter().any(|(k, _)| k.as_str() == Some(name)))
            })
            .unwrap_or(false)
    }

    fn cleared_answer(&self, section: &str, version: u64) -> Answer {
        let q = quote(section);
        Answer::new(
            200,
            format!(r#"{{"cleared":true,"section":{q},"config_version":{version}}}"#),
        )
        .tagged(self.etag())
    }

    /// `POST /hooks`: registers one runtime hook `{ name, config }` and applies it live.
    pub(crate) async fn post_hook(&self, body: &[u8]) -> Answer {
        let Some(doc) = object(body) else {
            return malformed_body();
        };
        let Some(name) = doc
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return Answer::refuse(400, "malformed_body", "missing field `name`");
        };
        if self.is_base_file_hook(name) {
            return Answer::conflict(
                "base_defined",
                format!("hook `{name}` is defined in the base config file"),
            );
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
            return Some(Answer::conflict(
                "base_defined",
                format!("hook `{name}` is defined in the base config file"),
            ));
        }
        match (method, sub) {
            ("PUT", None) => {
                let Some(raw) = object(body) else {
                    return Some(malformed_body());
                };
                let cfg = match raw.get("config") {
                    Some(v) if v.is_mapping() => v.clone(),
                    Some(_) => {
                        return Some(Answer::refuse(
                            400,
                            "malformed_body",
                            "`config` must be a JSON object",
                        ));
                    }
                    None => raw,
                };
                let mut candidate = self.live_doc();
                set_hook_in_doc(&mut candidate, name, cfg);
                Some(self.apply_hook_change(200, name, false, &candidate).await)
            }
            ("DELETE", None) => {
                let mut candidate = self.live_doc();
                if !remove_hook_in_doc(&mut candidate, name) {
                    return Some(missing_hook(name));
                }
                Some(self.apply_hook_change(204, name, true, &candidate).await)
            }
            ("PATCH", Some("settings")) => {
                let Some(patch) = object(body) else {
                    return Some(malformed_body());
                };
                let (replace, inner) = match patch.get("settings") {
                    Some(v) if v.is_mapping() => (true, v),
                    Some(_) => {
                        return Some(Answer::refuse(
                            400,
                            "malformed_body",
                            "`settings` must be a JSON object",
                        ));
                    }
                    None => (false, &patch),
                };
                let mut candidate = self.live_doc();
                if !patch_hook_settings_in_doc(&mut candidate, name, inner, replace) {
                    return Some(missing_hook(name));
                }
                Some(self.apply_hook_change(200, name, false, &candidate).await)
            }
            _ => None,
        }
    }

    /// `DELETE /overlay/{section}`: genuinely restores the named overlay section back to disk/boot truth.
    async fn delete_overlay(&self, section: &str) -> Answer {
        match section {
            "root" | "hooks" => {
                if section == "root" {
                    if let Some(store) = self.node.store() {
                        if let Err(err) = write_admin_auth_overlay(store, None).await {
                            return err;
                        }
                    }
                }
                let boot = yaml::from_str::<Value>(&self.boot_source).unwrap_or(Value::Null);
                let mut candidate = self.live_doc();
                let keys: &[&str] = if section == "root" {
                    &["security", "limits"]
                } else {
                    &["hooks"]
                };
                if let Some(map) = candidate.as_mapping_mut() {
                    for &key in keys {
                        if let Some(v) = boot.get(key) {
                            map.insert_key(Value::Text(key.into()), v.clone());
                        } else {
                            map.retain(|(k, _)| k.as_str() != Some(key));
                        }
                    }
                }
                let version = match Box::pin(self.apply_doc(&candidate)).await {
                    Ok(v) => v,
                    Err(refused) => return refused,
                };
                if section == "root" {
                    *wlock(&self.chain) = Arc::clone(&self.boot_chain);
                }
                self.cleared_answer(section, version)
            }
            "groups" => {
                self.groups.rebase(&self.live().source.0);
                self.cleared_answer(section, self.groups.publish())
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
        if !matches!(method, "GET" | "HEAD") {
            return None;
        }
        let store = rlock(&self.hooks_store);
        let found = store.iter().find(|(n, _)| n == name);
        match sub {
            None => Some(found.map_or_else(
                || missing_hook(name),
                |(_, cfg)| Answer::new(200, hook_item_json(name, cfg)),
            )),
            Some("health" | "schema" | "status") => Some(found.map_or_else(
                || missing_hook(name),
                |_| Answer::new(200, format!(r#"{{"name":{},"status":"ok"}}"#, quote(name))),
            )),
            _ => None,
        }
    }

    /// `/plugins*` routes.
    pub(crate) fn route_overlay_and_plugins(
        &self,
        method: &str,
        route: &str,
        body: &[u8],
    ) -> Option<Answer> {
        match (method, route) {
            ("GET" | "HEAD", "/plugins") => Some(Answer::new(200, r#"{"items":[]}"#)),
            ("POST", "/plugins" | "/plugins/inspect") => Some(if object(body).is_none() {
                malformed_body()
            } else {
                Answer::refuse(400, "plugins_disabled", "plugin staging is disabled")
            }),
            ("POST", "/plugins/reload" | "/plugins/rollback") => {
                Some(Answer::new(200, r#"{"reloaded":true}"#))
            }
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
        if let Err(refused) = self.precondition(Records::new(&request.head)) {
            return Some(refused);
        }
        let answer = if let Some(sec) = overlay {
            Box::pin(self.delete_overlay(sec)).await
        } else {
            match (method, route) {
                ("POST", "/config/apply") => Box::pin(self.apply(&request.body)).await,
                ("POST", "/config/reload") => Box::pin(self.reload()).await,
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
        Some(self.recorded(who, answer, summary))
    }
}

async fn write_admin_auth_overlay(
    store: &busbar_engine::store::CoreStore,
    value: Option<&[u8]>,
) -> Result<(), Answer> {
    let Ok(scope) = busbar_engine::store::Scope::host_private("admin-overlay") else {
        return Err(Answer::refuse(
            500,
            "store_unavailable",
            "invalid admin_auth overlay store scope",
        ));
    };
    let op = match value {
        Some(value) => busbar_engine::store::Op::Put {
            scope: &scope,
            schema: "overlay",
            key: b"admin_auth",
            value,
        },
        None => busbar_engine::store::Op::Delete {
            scope: &scope,
            schema: "overlay",
            key: b"admin_auth",
        },
    };
    store.commit(&[op]).await.map(|_| ()).map_err(|err| {
        Answer::refuse(
            503,
            "store_unavailable",
            format!("failed to update admin_auth overlay: {err:?}"),
        )
    })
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

/// Renders one hook admin read item, redacting `config.settings` values and listing sorted `settings_keys`.
pub(crate) fn hook_item_json(name: &str, cfg: &Value) -> String {
    let mut keys: Vec<&str> = cfg
        .get("settings")
        .and_then(Value::as_mapping)
        .map(|m| m.iter().filter_map(|(k, _)| k.as_str()).collect())
        .unwrap_or_default();
    keys.sort_unstable();
    let mut redacted = cfg.clone();
    if let Some(map) = redacted.as_mapping_mut() {
        map.retain(|(k, _)| k.as_str() != Some("settings"));
    }
    let keys_json: Vec<String> = keys.into_iter().map(quote).collect();
    format!(
        r#"{{"name":{},"settings_keys":[{}],"config":{}}}"#,
        quote(name),
        keys_json.join(","),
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
