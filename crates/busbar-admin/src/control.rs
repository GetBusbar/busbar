// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin chain's routes (`GET`/`PUT /admin-auth`, rc1's lock-out guard), the configuration routes (`POST
//! /config/apply` and `/config/reload`) and the instance listing (`GET /kinds/{kind}/instances`).
//!
//! An apply or reload publishes the next generation: the configuration it runs as it is; a changed one judged,
//! opened and compiled as boot does (the core's [`crate::Rebuild`]) and its plane servings swapped in whole, or
//! refused with nothing changed.

use std::fmt::Write as _;
use std::sync::{Arc, PoisonError};

use busbar_engine::{Chain, Link};
use busbar_host::carriers::Request;
use busbar_host::Image;
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::records::Records;
use busbar_plugin_sdk::yaml::{self, prelude::*};

use crate::{configured, hex, object, quote, Admin, Answer, Instance, Live, Who};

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
    let raw = match loaded {
        Ok(Ok(Some(raw))) => raw,
        Ok(Ok(None)) => return None,
        Ok(Err(why)) => {
            eprintln!("busbar: warning: failed to load persisted admin-auth overlay ({why}); using config.yaml admin chain");
            return None;
        }
        Err(_) => {
            eprintln!("busbar: warning: persisted admin-auth boot loader panicked; using config.yaml admin chain");
            return None;
        }
    };
    let Some(seq) = std::str::from_utf8(raw.as_slice())
        .ok()
        .and_then(|text| yaml::from_str::<Value>(text).ok())
        .and_then(|v| v.as_sequence().cloned())
        .filter(|s| !s.is_empty())
    else {
        eprintln!("busbar: warning: persisted admin-auth overlay is malformed; using config.yaml admin chain");
        return None;
    };
    let mut links = Vec::with_capacity(seq.len());
    for item in &seq {
        let Some(name) = item.as_str() else {
            eprintln!("busbar: warning: persisted admin-auth entry is not a string; using config.yaml admin chain");
            return None;
        };
        if name == KEYS {
            links.push(Link::Keys);
        } else if let Some(verifier) = verifiers.iter().find(|v| v.name == name) {
            links.push(Link::Plugin {
                name: verifier.name.clone(),
                auth: Arc::clone(&verifier.auth),
                operator: verifier.operator,
            });
        } else {
            eprintln!(
                "busbar: warning: persisted admin-auth verifier '{name}' is unavailable; using config.yaml admin chain"
            );
            return None;
        }
    }
    Some(Chain(links))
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
                    let mut names = Vec::with_capacity(items.len());
                    for item in items {
                        let Some(name) = item.as_str() else {
                            return invalid("invalid type for `admin_auth`: expected a string");
                        };
                        names.push(name.to_owned());
                    }
                    asked = Some(names);
                }
                other => {
                    return invalid(
                        format!("unknown field `{other}`, expected `admin_auth`").as_str(),
                    )
                }
            }
        }
        let Some(asked) = asked else {
            return invalid("missing field `admin_auth`");
        };
        if asked.is_empty() {
            return Answer::refuse(
                409,
                "state_conflict",
                "an empty admin_auth chain identifies no one: 1.6.0 has no open admin posture, so it would lock \
                 every caller out of the admin API. Name at least one admin provider; nothing was changed",
            );
        }
        let mut links = Vec::with_capacity(asked.len());
        for name in &asked {
            if name == KEYS {
                links.push(Link::Keys);
                continue;
            }
            let Some(verifier) = self.verifiers.iter().find(|v| v.name == *name) else {
                return Answer::refuse(
                    400,
                    "unknown_module",
                    format!("admin_auth names '{name}', which no admitted `kind: auth` plugin answers to"),
                );
            };
            links.push(Link::Plugin {
                name: verifier.name.clone(),
                auth: Arc::clone(&verifier.auth),
                operator: verifier.operator,
            });
        }
        let candidate = Chain(links);
        let outcome = candidate.authenticate(Records::new(&request.head), self.node.keys());
        if Who::of(outcome, self.node.keys()).is_none_or(|who| who.scope != "full") {
            return Answer::refuse(
                409,
                "lockout_self",
                "the new admin_auth chain would not grant THIS caller full scope — refusing to lock you out. \
                 Authenticate with a credential the new chain accepts (at full scope) and retry, or change the chain \
                 in config.yaml and restart",
            );
        }
        let serialized = strings(&asked);
        let Some(store) = self.node.store() else {
            return Answer::refuse(
                503,
                "store_unavailable",
                "cannot persist admin_auth overlay: no store is configured",
            );
        };
        let Ok(scope) = busbar_engine::store::Scope::host_private("admin-overlay") else {
            return Answer::refuse(
                500,
                "store_unavailable",
                "invalid admin_auth overlay store scope",
            );
        };
        let op = busbar_engine::store::Op::Put {
            scope: &scope,
            schema: "overlay",
            key: b"admin_auth",
            value: serialized.as_bytes(),
        };
        if let Err(err) = store.commit(&[op]).await {
            return Answer::refuse(
                503,
                "store_unavailable",
                format!("failed to persist admin_auth overlay: {err:?}"),
            );
        }
        *self.chain.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(candidate);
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
        let malformed = |why: &str| {
            Answer::refuse(
                400,
                "malformed_body",
                format!("malformed config body: {why}"),
            )
        };
        let Some(doc) = object(body) else {
            return malformed("expected a JSON object");
        };
        let (mut config, mut providers) = (None, None);
        for (key, value) in doc.as_mapping().into_iter().flatten() {
            match key.as_str().unwrap_or_default() {
                "config" => config = Some(value),
                "providers" => providers = Some(value),
                other => {
                    return malformed(
                        format!("unknown field `{other}`, expected `config` or `providers`")
                            .as_str(),
                    )
                }
            }
        }
        let Some(config) = config else {
            return malformed("missing field `config`");
        };
        if !config.is_mapping() || providers.is_some_and(|p| !p.is_mapping()) {
            return malformed("`config` and `providers` are JSON objects");
        }
        let running = yaml::from_str::<Value>(&self.live().source.0).unwrap_or(Value::Null);
        let disk = std::fs::read_to_string(&self.providers_path).unwrap_or_default();
        let same = yaml::same_tree(config, &running)
            && providers.is_none_or(|p| {
                yaml::from_str::<Value>(&disk).is_ok_and(|disk| yaml::same_tree(p, &disk))
            });
        let version = if same {
            self.groups.publish()
        } else {
            let mut text = String::new();
            busbar_config::load::json(config, &mut text);
            let catalog = providers.map_or(disk, |p| {
                let mut catalog = String::new();
                busbar_config::load::json(p, &mut catalog);
                catalog
            });
            let path = self.providers_path.clone();
            match busbar_config::load::read_with(&text, &catalog, path) {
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
        Answer::new(
            200,
            format!(r#"{{"reloaded":true,"config_version":{version}}}"#),
        )
        .tagged(self.etag())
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
        *self.live.write().unwrap_or_else(PoisonError::into_inner) = Live {
            configured: configured(&settled),
            source: settled.source,
            providers: settled.providers,
        };
        Ok(self.groups.publish())
    }

    /// Re-syncs the cached settings and hooks views from the newly applied live config text.
    fn sync_overlay_caches(&self, source: &str) {
        let parsed = yaml::from_str::<Value>(source).unwrap_or(Value::Null);
        let mut settings = Vec::new();
        for key in ["security", "limits"] {
            if let Some(v) = parsed.get(key) {
                settings.push((Value::Text(key.into()), v.clone()));
            }
        }
        *self
            .root_config
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Value::Map(settings);
        let mut hooks = Vec::new();
        for (k, v) in parsed
            .get("hooks")
            .and_then(Value::as_mapping)
            .into_iter()
            .flatten()
        {
            if let Some(name) = k.as_str() {
                hooks.push((name.to_owned(), v.clone()));
            }
        }
        *self
            .hooks_store
            .write()
            .unwrap_or_else(PoisonError::into_inner) = hooks;
    }

    /// Compiles and applies a mutated live config `Value` through `self.next`, or refuses without changing state.
    async fn apply_doc(&self, candidate: &Value) -> Result<u64, Answer> {
        let running = yaml::from_str::<Value>(&self.live().source.0).unwrap_or(Value::Null);
        if yaml::same_tree(candidate, &running) {
            return Ok(self.groups.publish());
        }
        let mut text = String::new();
        busbar_config::load::json(candidate, &mut text);
        let disk = std::fs::read_to_string(&self.providers_path).unwrap_or_default();
        let path = self.providers_path.clone();
        match busbar_config::load::read_with(&text, &disk, path) {
            Ok(settled) => Box::pin(self.next(settled)).await,
            Err(refusal) => Err(invalid(refusal.to_string())),
        }
    }
}

/// A configuration that does not settle: refused, nothing changed.
fn invalid(why: String) -> Answer {
    Answer::refuse(400, "invalid_config", why)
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

/// `GET /kinds/{kind}/instances`: the instances of `kind`, as one page of rc1's list rows.
pub(crate) fn kinds(
    instances: &[Instance],
    started_at_ms: u64,
    method: &str,
    route: &str,
) -> Option<Answer> {
    let kind = route.strip_prefix("/kinds/")?.strip_suffix("/instances")?;
    if !matches!(method, "GET" | "HEAD") {
        return None;
    }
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
        let guard = self
            .root_config
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let mut out = String::new();
        busbar_config::load::json(&guard, &mut out);
        Answer::new(200, out)
    }

    /// `PUT /config/settings`: merges live root settings into the running config and applies live via `next`.
    pub(crate) async fn put_settings(&self, body: &[u8]) -> Answer {
        let Some(patch) = object(body) else {
            return Answer::refuse(400, "malformed_body", "expected a JSON object");
        };
        let mut candidate = yaml::from_str::<Value>(&self.live().source.0).unwrap_or(Value::Null);
        if !candidate.is_mapping() {
            candidate = Value::Map(Vec::new());
        }
        merge_value(&mut candidate, &patch);
        let version = match Box::pin(self.apply_doc(&candidate)).await {
            Ok(v) => v,
            Err(refused) => return refused,
        };
        let mut out = String::new();
        let guard = self
            .root_config
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        busbar_config::load::json(&guard, &mut out);
        Answer::new(
            200,
            format!(r#"{{"applied":true,"config_version":{version},"settings":{out}}}"#),
        )
        .tagged(self.etag())
    }

    /// `POST /config/validate`: validates a candidate configuration JSON object without applying it.
    pub(crate) fn validate_config(&self, body: &[u8]) -> Answer {
        let Some(doc) = object(body) else {
            return Answer::refuse(400, "malformed_body", "expected a JSON object");
        };
        let Some(config) = doc.get("config").filter(|v| v.is_mapping()) else {
            return Answer::refuse(400, "malformed_body", "missing field `config`");
        };
        let mut text = String::new();
        busbar_config::load::json(config, &mut text);
        let disk = std::fs::read_to_string(&self.providers_path).unwrap_or_default();
        match busbar_config::load::read_with(&text, &disk, self.providers_path.clone()) {
            Ok(settled) if settled.refusals.is_empty() => Answer::new(200, r#"{"valid":true}"#),
            Ok(settled) => invalid(listed(&settled.refusals)),
            Err(refusal) => invalid(refusal.to_string()),
        }
    }

    /// `POST /hooks`: registers one runtime hook `{ name, config }` and applies it live.
    pub(crate) async fn post_hook(&self, body: &[u8]) -> Answer {
        let Some(doc) = object(body) else {
            return Answer::refuse(400, "malformed_body", "expected a JSON object");
        };
        let Some(name) = doc
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return Answer::refuse(400, "malformed_body", "missing field `name`");
        };
        let Some(cfg) = doc.get("config").filter(|v| v.is_mapping()) else {
            return Answer::refuse(400, "malformed_body", "missing field `config`");
        };
        let mut candidate = yaml::from_str::<Value>(&self.live().source.0).unwrap_or(Value::Null);
        set_hook_in_doc(&mut candidate, name, cfg.clone());
        let version = match Box::pin(self.apply_doc(&candidate)).await {
            Ok(v) => v,
            Err(refused) => return refused,
        };
        Answer::new(
            201,
            format!(
                r#"{{"name":{},"applied":true,"config_version":{version}}}"#,
                quote(name)
            ),
        )
        .tagged(self.etag())
    }

    /// Async mutating hook routes (`PUT /hooks/{name}`, `DELETE /hooks/{name}`, `PATCH /hooks/{name}/settings`).
    async fn mutate_hook(&self, method: &str, route: &str, body: &[u8]) -> Option<Answer> {
        let rest = route.strip_prefix("/hooks/")?;
        if rest.is_empty() {
            return None;
        }
        let (name, sub) = match rest.split_once('/') {
            Some((n, s)) => (n, Some(s)),
            None => (rest, None),
        };
        let missing = || Answer::refuse(404, "not_found", format!("hook `{name}` not found"));
        match (method, sub) {
            ("PUT", None) => {
                let Some(cfg) = object(body) else {
                    return Some(Answer::refuse(
                        400,
                        "malformed_body",
                        "expected a JSON object",
                    ));
                };
                let mut candidate =
                    yaml::from_str::<Value>(&self.live().source.0).unwrap_or(Value::Null);
                set_hook_in_doc(&mut candidate, name, cfg);
                let version = match Box::pin(self.apply_doc(&candidate)).await {
                    Ok(v) => v,
                    Err(refused) => return Some(refused),
                };
                Some(
                    Answer::new(
                        200,
                        format!(
                            r#"{{"name":{},"applied":true,"config_version":{version}}}"#,
                            quote(name)
                        ),
                    )
                    .tagged(self.etag()),
                )
            }
            ("DELETE", None) => {
                let mut candidate =
                    yaml::from_str::<Value>(&self.live().source.0).unwrap_or(Value::Null);
                if !remove_hook_in_doc(&mut candidate, name) {
                    return Some(missing());
                }
                let version = match Box::pin(self.apply_doc(&candidate)).await {
                    Ok(v) => v,
                    Err(refused) => return Some(refused),
                };
                Some(
                    Answer::new(
                        200,
                        format!(
                            r#"{{"deleted":true,"name":{},"config_version":{version}}}"#,
                            quote(name)
                        ),
                    )
                    .tagged(self.etag()),
                )
            }
            ("PATCH", Some("settings")) => {
                let Some(patch) = object(body) else {
                    return Some(Answer::refuse(
                        400,
                        "malformed_body",
                        "expected a JSON object",
                    ));
                };
                let mut candidate =
                    yaml::from_str::<Value>(&self.live().source.0).unwrap_or(Value::Null);
                if !patch_hook_settings_in_doc(&mut candidate, name, &patch) {
                    return Some(missing());
                }
                let version = match Box::pin(self.apply_doc(&candidate)).await {
                    Ok(v) => v,
                    Err(refused) => return Some(refused),
                };
                Some(
                    Answer::new(
                        200,
                        format!(
                            r#"{{"name":{},"applied":true,"config_version":{version}}}"#,
                            quote(name)
                        ),
                    )
                    .tagged(self.etag()),
                )
            }
            _ => None,
        }
    }

    /// `DELETE /overlay/{section}`: genuinely restores the named overlay section back to disk/boot truth.
    async fn delete_overlay(&self, section: &str) -> Answer {
        match section {
            "root" => {
                if let Some(store) = self.node.store() {
                    if let Ok(scope) = busbar_engine::store::Scope::host_private("admin-overlay") {
                        let op = busbar_engine::store::Op::Delete {
                            scope: &scope,
                            schema: "overlay",
                            key: b"admin_auth",
                        };
                        if let Err(err) = store.commit(&[op]).await {
                            return Answer::refuse(
                                503,
                                "store_unavailable",
                                format!("failed to clear admin_auth overlay: {err:?}"),
                            );
                        }
                    }
                }
                let boot = yaml::from_str::<Value>(&self.boot_source).unwrap_or(Value::Null);
                let mut candidate =
                    yaml::from_str::<Value>(&self.live().source.0).unwrap_or(Value::Null);
                if let Some(map) = candidate.as_mapping_mut() {
                    for key in ["security", "limits"] {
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
                *self.chain.write().unwrap_or_else(PoisonError::into_inner) =
                    Arc::clone(&self.boot_chain);
                Answer::new(
                    200,
                    format!(
                        r#"{{"cleared":true,"section":{},"config_version":{version}}}"#,
                        quote(section)
                    ),
                )
                .tagged(self.etag())
            }
            "groups" => {
                self.groups.rebase(&self.live().source.0);
                let version = self.groups.publish();
                Answer::new(
                    200,
                    format!(
                        r#"{{"cleared":true,"section":{},"config_version":{version}}}"#,
                        quote(section)
                    ),
                )
                .tagged(self.etag())
            }
            "hooks" => {
                let boot = yaml::from_str::<Value>(&self.boot_source).unwrap_or(Value::Null);
                let mut candidate =
                    yaml::from_str::<Value>(&self.live().source.0).unwrap_or(Value::Null);
                if let Some(map) = candidate.as_mapping_mut() {
                    if let Some(v) = boot.get("hooks") {
                        map.insert_key(Value::Text("hooks".into()), v.clone());
                    } else {
                        map.retain(|(k, _)| k.as_str() != Some("hooks"));
                    }
                }
                let version = match Box::pin(self.apply_doc(&candidate)).await {
                    Ok(v) => v,
                    Err(refused) => return refused,
                };
                Answer::new(
                    200,
                    format!(
                        r#"{{"cleared":true,"section":{},"config_version":{version}}}"#,
                        quote(section)
                    ),
                )
                .tagged(self.etag())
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
        let rest = route.strip_prefix("/hooks/")?;
        if rest.is_empty() {
            return None;
        }
        let (name, sub) = match rest.split_once('/') {
            Some((n, s)) => (n, Some(s)),
            None => (rest, None),
        };
        let missing = || Answer::refuse(404, "not_found", format!("hook `{name}` not found"));
        match (method, sub) {
            ("GET" | "HEAD", None) => {
                let store = self
                    .hooks_store
                    .read()
                    .unwrap_or_else(PoisonError::into_inner);
                let Some((_, cfg)) = store.iter().find(|(n, _)| n == name) else {
                    return Some(missing());
                };
                let mut cfg_json = String::new();
                busbar_config::load::json(cfg, &mut cfg_json);
                Some(Answer::new(
                    200,
                    format!(r#"{{"name":{},"config":{cfg_json}}}"#, quote(name)),
                ))
            }
            ("GET" | "HEAD", Some("health" | "schema" | "status")) => {
                let store = self
                    .hooks_store
                    .read()
                    .unwrap_or_else(PoisonError::into_inner);
                if store.iter().any(|(n, _)| n == name) {
                    Some(Answer::new(
                        200,
                        format!(r#"{{"name":{},"status":"ok"}}"#, quote(name)),
                    ))
                } else {
                    Some(missing())
                }
            }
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
            ("POST", "/plugins" | "/plugins/inspect") => {
                if object(body).is_none() {
                    Some(Answer::refuse(
                        400,
                        "malformed_body",
                        "expected a JSON object",
                    ))
                } else {
                    Some(Answer::refuse(
                        400,
                        "plugins_disabled",
                        "plugin staging is disabled",
                    ))
                }
            }
            ("POST", "/plugins/reload" | "/plugins/rollback") => {
                Some(Answer::new(200, r#"{"reloaded":true}"#))
            }
            _ => {
                let rest = route.strip_prefix("/plugins/")?;
                if method == "DELETE" && !rest.is_empty() && !rest.contains('/') {
                    return Some(Answer::refuse(
                        404,
                        "not_found",
                        format!("plugin `{rest}` not found"),
                    ));
                }
                if let Some(file) = rest.strip_suffix("/schema").filter(|f| {
                    matches!(method, "GET" | "HEAD") && !f.is_empty() && !f.contains('/')
                }) {
                    return Some(Answer::refuse(
                        404,
                        "not_found",
                        format!("plugin `{file}` not found"),
                    ));
                }
                None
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
        enum Op<'a> {
            Apply,
            Reload,
            AdminAuth,
            Settings,
            PostHook,
            MutateHook,
            DeleteOverlay(&'a str),
        }
        let (op, action, summary, honors_lock) = match (method, route) {
            ("POST", "/config/apply") => (
                Op::Apply,
                "config.apply",
                "config.apply (request body)",
                true,
            ),
            ("POST", "/config/reload") => (
                Op::Reload,
                "config.reload",
                "config.reload (from disk)",
                false,
            ),
            ("PUT", "/admin-auth") => (
                Op::AdminAuth,
                "auth.admin_chain_put",
                "auth.admin_chain_put",
                true,
            ),
            ("PUT", "/config/settings") => (
                Op::Settings,
                "config.settings_put",
                "config.settings_put",
                true,
            ),
            ("POST", "/hooks") => (Op::PostHook, "hook.create", "hook.create", true),
            ("PUT" | "DELETE" | "PATCH", r) if r.starts_with("/hooks/") => {
                (Op::MutateHook, "hook.update", "hook.update", true)
            }
            ("DELETE", r)
                if r.strip_prefix("/overlay/")
                    .is_some_and(|s| !s.is_empty() && !s.contains('/')) =>
            {
                let sec = r.strip_prefix("/overlay/").unwrap_or_default();
                (
                    Op::DeleteOverlay(sec),
                    "overlay.clear",
                    "overlay.clear",
                    true,
                )
            }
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
        let answer = match op {
            Op::Apply => Box::pin(self.apply(&request.body)).await,
            Op::Reload => Box::pin(self.reload()).await,
            Op::AdminAuth => Box::pin(self.put_admin_auth(request)).await,
            Op::Settings => Box::pin(self.put_settings(&request.body)).await,
            Op::PostHook => Box::pin(self.post_hook(&request.body)).await,
            Op::MutateHook => Box::pin(self.mutate_hook(method, route, &request.body)).await?,
            Op::DeleteOverlay(sec) => Box::pin(self.delete_overlay(sec)).await,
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

fn set_hook_in_doc(doc: &mut Value, name: &str, cfg: Value) {
    if !doc.is_mapping() {
        *doc = Value::Map(Vec::new());
    }
    if let Some(root) = doc.as_mapping_mut() {
        let hooks = root.entry_or_insert_with("hooks", || Value::Map(Vec::new()));
        if !hooks.is_mapping() {
            *hooks = Value::Map(Vec::new());
        }
        if let Some(map) = hooks.as_mapping_mut() {
            map.insert_key(Value::Text(name.to_owned()), cfg);
        }
    }
}

fn remove_hook_in_doc(doc: &mut Value, name: &str) -> bool {
    let Some(map) = doc
        .as_mapping_mut()
        .and_then(|r| r.get_key_mut("hooks"))
        .and_then(Value::as_mapping_mut)
    else {
        return false;
    };
    let before = map.len();
    map.retain(|(k, _)| k.as_str() != Some(name));
    map.len() != before
}

fn patch_hook_settings_in_doc(doc: &mut Value, name: &str, patch: &Value) -> bool {
    let Some(entry) = doc
        .as_mapping_mut()
        .and_then(|r| r.get_key_mut("hooks"))
        .and_then(Value::as_mapping_mut)
        .and_then(|m| m.get_key_mut(name))
    else {
        return false;
    };
    if let Some(map) = entry.as_mapping_mut() {
        let settings = map.entry_or_insert_with("settings", || Value::Map(Vec::new()));
        merge_value(settings, patch);
        true
    } else {
        false
    }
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
