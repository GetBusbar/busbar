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

/// One recorded version: its number, unix seconds, principal and summary.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Version {
    version: u64,
    ts: u64,
    principal: String,
    summary: String,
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
    /// Records `version` (a version recorded again replaces the earlier record).
    pub(crate) fn record(&self, version: u64, principal: &str, summary: &str) {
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
        });
    }

    fn get(&self, version: u64) -> Option<Version> {
        let kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        kept.iter().find(|v| v.version == version).cloned()
    }

    /// `GET /config/versions`: every retained version, newest first.
    pub(crate) fn list(&self) -> Answer {
        let kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let items: Vec<String> = kept.iter().rev().map(|version| version.json("")).collect();
        Answer::new(
            200,
            format!(r#"{{"items":[{}],"next_cursor":null}}"#, items.join(",")),
        )
    }

    /// `GET /config/versions/{v}`: one retained version and its (empty) hook surface.
    pub(crate) fn one(&self, v: &str) -> Answer {
        let Ok(number) = v.parse::<u64>() else {
            return Answer::refuse(
                400,
                "non_numeric_path",
                format!("config version must be a non-negative integer; got `{v}`"),
            );
        };
        let Some(version) = self.get(number) else {
            return unknown(number);
        };
        Answer::new(200, version.json(r#","hooks":{},"global_hooks":[]"#))
    }
}

/// A version this process never recorded, or pruned.
fn unknown(version: u64) -> Answer {
    Answer::refuse(
        404,
        "unknown_resource",
        format!("config version {version} (pruned or never recorded)"),
    )
}

impl Admin {
    /// The answer of a configuration mutation, its new generation recorded as `summary` by `who` when it committed.
    pub(crate) fn recorded(&self, who: &Who, answer: Answer, summary: &str) -> Answer {
        if answer.status < 300 {
            self.versions
                .record(self.groups.generation(), &who.principal, summary);
        }
        answer
    }

    /// `POST /config/rollback`: `{"version": N}`; a retained version is restored as the next generation.
    pub(crate) fn rollback(&self, who: &Who, body: &[u8]) -> Answer {
        let invalid =
            |why: &str| Answer::refuse(400, "malformed_body", format!("invalid body: {why}"));
        let Some(doc) = object(body) else {
            return invalid("expected a JSON object");
        };
        let mut asked = None;
        for (key, value) in doc.as_mapping().into_iter().flatten() {
            match key.as_str().unwrap_or_default() {
                "version" => match value.as_u64() {
                    Some(version) => asked = Some(version),
                    None => {
                        return invalid(
                            "invalid type for `version`: expected a non-negative integer",
                        )
                    }
                },
                other => {
                    return invalid(format!("unknown field `{other}`, expected `version`").as_str())
                }
            }
        }
        let Some(version) = asked else {
            return invalid("missing field `version`");
        };
        // rc1 audits the rollback on its target version: applied, or rejected when it is not retained.
        let resource = format!("config:v{version}");
        let audit = |outcome: &str| {
            self.node
                .ledger()
                .admin("config.rollback", &resource, outcome, &who.principal);
        };
        if self.versions.get(version).is_none() {
            audit("rejected");
            return unknown(version);
        }
        let next = self.groups.publish();
        audit("applied");
        self.versions.record(
            next,
            &who.principal,
            &format!("config.rollback to v{version}"),
        );
        Answer::new(
            200,
            format!(r#"{{"restored_version":{version},"config_version":{next}}}"#),
        )
        .tagged(self.etag())
    }

    /// `GET /hooks`: lists every configured or runtime-registered hook.
    pub(crate) fn hooks(&self) -> Answer {
        let store = self
            .hooks_store
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let mut items = Vec::with_capacity(store.len());
        for (name, cfg) in store.iter() {
            let mut cfg_json = String::new();
            busbar_config::load::json(cfg, &mut cfg_json);
            items.push(format!(r#"{{"name":{},"config":{cfg_json}}}"#, quote(name)));
        }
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
