// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The configuration history (rc1's version log): every generation a configuration mutation publishes is recorded
//! with its time, principal and summary (the boot's as version 0, `system`, `boot`), the newest 100 retained.
//! `GET /config/versions` lists them newest first, `GET /config/versions/{v}` reads one, and `POST
//! /config/rollback` restores a retained version's hook surface as a NEW version. This core keeps no hook registry
//! of its own yet, so every version's hook surface is the empty one and a rollback republishes the configuration in
//! force.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use busbar_plugin_sdk::yaml::prelude::*;

use crate::{object, quote, Admin, Answer, Who};

/// rc1's retention: the newest versions kept.
const MAX_VERSIONS: usize = 100;

/// One recorded version: its number, unix seconds, principal, summary, and captured hook surface.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Version {
    version: u64,
    ts: u64,
    principal: String,
    summary: String,
    pub(crate) hooks: Vec<(String, Value)>,
    pub(crate) global_hooks: Vec<String>,
}

impl Version {
    /// The version as JSON, `tail` (more members) after its own.
    fn json(&self, tail: &str) -> String {
        format!(
            r#"{{"version":{},"ts":{},"principal":{},"summary":{}{tail}}}"#,
            self.version,
            self.ts,
            quote(&self.principal),
            quote(&self.summary),
        )
    }
}

/// The retained versions, oldest first.
#[derive(Debug, Default)]
pub(crate) struct Versions(Mutex<VecDeque<Version>>);

impl Versions {
    /// Records `version` carrying its current hook snapshot (a version recorded again replaces the earlier record).
    pub(crate) fn record_with(
        &self,
        version: u64,
        principal: &str,
        summary: &str,
        hooks: Vec<(String, Value)>,
        global_hooks: Vec<String>,
    ) {
        let ts = crate::now_secs();
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = kept.iter().position(|v| v.version == version) {
            kept.remove(at);
        }
        while kept.len() >= MAX_VERSIONS {
            kept.pop_front();
        }
        kept.push_back(Version {
            version,
            ts,
            principal: principal.to_owned(),
            summary: summary.to_owned(),
            hooks,
            global_hooks,
        });
    }

    /// Records `version`, preserving the previous recorded hook snapshot.
    pub(crate) fn record(&self, version: u64, principal: &str, summary: &str) {
        let (hooks, global_hooks) = {
            let kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            kept.back()
                .map(|v| (v.hooks.clone(), v.global_hooks.clone()))
                .unwrap_or_default()
        };
        self.record_with(version, principal, summary, hooks, global_hooks);
    }

    pub(crate) fn get(&self, version: u64) -> Option<Version> {
        let kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        kept.iter().find(|v| v.version == version).cloned()
    }

    pub(crate) fn list(&self) -> Answer {
        let kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let items: Vec<_> = kept.iter().rev().map(|v| v.json("")).collect();
        Answer::new(
            200,
            format!(r#"{{"items":[{}],"next_cursor":null}}"#, items.join(",")),
        )
    }

    pub(crate) fn one(&self, v: &str) -> Answer {
        let Ok(n) = v.parse::<u64>() else {
            return Answer::refuse(
                400,
                "non_numeric_path",
                format!("config version must be a non-negative integer; got `{v}`"),
            );
        };
        self.get(n).map_or_else(
            || unknown(n),
            |ver| {
                let mut hooks_json = String::from("{");
                for (i, (name, cfg)) in ver.hooks.iter().enumerate() {
                    if i > 0 {
                        hooks_json.push(',');
                    }
                    hooks_json.push_str(&quote(name));
                    hooks_json.push(':');
                    hooks_json.push_str(&crate::control::hook_item_json(name, cfg));
                }
                hooks_json.push('}');
                let globals: Vec<String> = ver.global_hooks.iter().map(|g| quote(g)).collect();
                let tail = format!(
                    r#","hooks":{hooks_json},"global_hooks":[{}]"#,
                    globals.join(",")
                );
                Answer::new(200, ver.json(&tail))
            },
        )
    }

    /// `GET /config/diff?from=N&to=M`: structured diff of hooks and global hook wiring between two retained versions.
    pub(crate) fn diff(&self, query: &str) -> Answer {
        let (mut from, mut to) = (None, None);
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            match k {
                "from" => match v.parse::<u64>() {
                    Ok(n) => from = Some(n),
                    Err(_) => {
                        return Answer::refuse(
                            400,
                            "invalid_query_value",
                            format!("`from` must be a non-negative integer; got `{v}`"),
                        )
                    }
                },
                "to" => match v.parse::<u64>() {
                    Ok(n) => to = Some(n),
                    Err(_) => {
                        return Answer::refuse(
                            400,
                            "invalid_query_value",
                            format!("`to` must be a non-negative integer; got `{v}`"),
                        )
                    }
                },
                _ => {}
            }
        }
        let (Some(from_v), Some(to_v)) = (from, to) else {
            return Answer::refuse(
                400,
                "invalid_query_value",
                "query parameters `from` and `to` (non-negative integers) are required",
            );
        };
        let Some(a) = self.get(from_v) else {
            return unknown(from_v);
        };
        let Some(b) = self.get(to_v) else {
            return unknown(to_v);
        };
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut changed = Vec::new();
        for (name, b_cfg) in &b.hooks {
            match a.hooks.iter().find(|(n, _)| n == name) {
                None => added.push(quote(name)),
                Some((_, a_cfg)) if !busbar_plugin_sdk::yaml::same_tree(a_cfg, b_cfg) => {
                    changed.push(quote(name));
                }
                _ => {}
            }
        }
        for (name, _) in &a.hooks {
            if !b.hooks.iter().any(|(n, _)| n == name) {
                removed.push(quote(name));
            }
        }
        added.sort_unstable();
        removed.sort_unstable();
        changed.sort_unstable();
        let global_delta = if a.global_hooks != b.global_hooks {
            let af: Vec<String> = a.global_hooks.iter().map(|g| quote(g)).collect();
            let bt: Vec<String> = b.global_hooks.iter().map(|g| quote(g)).collect();
            format!(
                r#","global_hooks":{{"from":[{}],"to":[{}]}}"#,
                af.join(","),
                bt.join(",")
            )
        } else {
            String::new()
        };
        Answer::new(
            200,
            format!(
                r#"{{"from":{from_v},"to":{to_v},"hooks":{{"added":[{}],"removed":[{}],"changed":[{}]}}{global_delta}}}"#,
                added.join(","),
                removed.join(","),
                changed.join(",")
            ),
        )
    }
}

fn unknown(version: u64) -> Answer {
    Answer::refuse(
        404,
        "unknown_resource",
        format!("config version {version} (pruned or never recorded)"),
    )
}

impl Admin {
    pub(crate) fn recorded(&self, who: &Who, answer: Answer, summary: &str) -> Answer {
        if answer.status < 300 {
            let hooks = crate::rlock(&self.hooks_store).clone();
            let globals = crate::control::global_hooks_of(&self.live().source.0);
            self.versions.record_with(
                self.groups.generation(),
                &who.principal,
                summary,
                hooks,
                globals,
            );
        }
        answer
    }

    pub(crate) async fn rollback(&self, who: &Who, body: &[u8]) -> Answer {
        let invalid = |why: &str| Answer::bad("malformed_body", format!("invalid body: {why}"));
        let Some(doc) = object(body) else {
            return invalid("expected a JSON object");
        };
        let version = match doc.as_mapping().map(Vec::as_slice) {
            Some([(k, v)]) if k.as_str() == Some("version") => match v.as_u64() {
                Some(v) => v,
                None => {
                    return invalid("invalid type for `version`: expected a non-negative integer")
                }
            },
            Some(m) => {
                if let Some((k, _)) = m.iter().find(|(k, _)| k.as_str() != Some("version")) {
                    return invalid(&format!(
                        "unknown field `{}`, expected `version`",
                        k.as_str().unwrap_or_default()
                    ));
                }
                return invalid("missing field `version`");
            }
            None => return invalid("missing field `version`"),
        };
        let resource = format!("config:v{version}");
        let audit = |out| {
            self.node
                .ledger()
                .admin("config.rollback", &resource, out, &who.principal)
        };
        let Some(target) = self.versions.get(version) else {
            audit("rejected");
            return unknown(version);
        };
        let next = match Box::pin(self.restore_hooks(&target.hooks)).await {
            Ok(v) => v,
            Err(refused) => {
                audit("rejected");
                return refused;
            }
        };
        audit("applied");
        self.versions.record_with(
            next,
            &who.principal,
            &format!("config.rollback to v{version}"),
            target.hooks,
            target.global_hooks,
        );
        Answer::new(
            200,
            format!(r#"{{"restored_version":{version},"config_version":{next}}}"#),
        )
        .tagged(self.etag())
    }

    pub(crate) fn hooks(&self) -> Answer {
        let items: Vec<_> = crate::rlock(&self.hooks_store)
            .iter()
            .map(|(n, c)| crate::control::hook_item_json(n, c))
            .collect();
        Answer::new(
            200,
            format!(r#"{{"items":[{}],"next_cursor":null}}"#, items.join(",")),
        )
    }
}

/// rc1's version summary of a group write: `group.<verb> group:<name>` (create, replace, patch, delete; a create
/// names its group in the body).
pub(crate) fn group_write(method: &str, route: &str, body: &[u8]) -> Option<String> {
    let (verb, name) = match (method, route.strip_prefix("/groups")?) {
        ("POST", "") => ("create", object(body)?.get("name")?.as_str()?.to_owned()),
        (method, path) => {
            let name = path.strip_prefix('/')?;
            let verb = match method {
                "PUT" => "replace",
                "PATCH" => "patch",
                "DELETE" => "delete",
                _ => return None,
            };
            (verb, name.to_owned())
        }
    };
    Some(format!("group.{verb} group:{name}"))
}
