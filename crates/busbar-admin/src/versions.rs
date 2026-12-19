// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The configuration history (rc1's version log): every generation a configuration mutation publishes is recorded
//! with its time, principal and summary (the boot's as version 0, `system`, `boot`), the newest 100 retained.
//! `GET /config/versions` lists them newest first, `GET /config/versions/{v}` reads one, and `POST
//! /config/rollback` restores a retained version's hook surface as a NEW version. This core keeps no hook registry
//! of its own yet, so every version's hook surface is the empty one and a rollback republishes the configuration in
//! force.

use std::collections::VecDeque;
use std::sync::Mutex;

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
        let mut kept = crate::lock_of(&self.0);
        if let Some(at) = kept.iter().position(|v| v.version == version) {
            kept.remove(at);
        }
        let pos = kept.partition_point(|v| v.version < version);
        kept.insert(
            pos,
            Version {
                version,
                ts,
                principal: principal.to_owned(),
                summary: summary.to_owned(),
                hooks,
                global_hooks,
            },
        );
        while kept.len() > MAX_VERSIONS {
            kept.pop_front();
        }
    }

    busbar_engine::impl_one! {
        #[cfg(test)]
        pub(crate) fn record(&self, version: u64, principal: &str, summary: &str) { let (hooks, global_hooks) = { let kept = crate::lock_of(&self.0); kept.iter().rev().find(|v| v.version < version).map(|v| (v.hooks.clone(), v.global_hooks.clone())).unwrap_or_default() }; self.record_with(version, principal, summary, hooks, global_hooks); }
        pub(crate) fn get(&self, version: u64) -> Option<Version> { crate::lock_of(&self.0).iter().find(|v| v.version == version).cloned() }
    }

    #[cfg(test)]
    pub(crate) fn list(&self) -> Answer {
        self.list_query("")
    }

    pub(crate) fn list_query(&self, query: &str) -> Answer {
        const PREFIX: &str = "k1.config-versions..";
        let (limit, cursor) = match crate::parse_page_query(query, PREFIX, 100, &[]) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let after = match cursor {
            Some(raw) => match raw.parse::<u64>() {
                Ok(n) => Some(n),
                Err(_) => return Answer::bad("malformed_cursor", "invalid pagination cursor"),
            },
            None => None,
        };
        let kept = crate::lock_of(&self.0);
        let rows: Vec<_> = kept
            .iter()
            .rev()
            .filter(|v| after.is_none_or(|a| v.version < a))
            .take(limit.saturating_add(1))
            .collect();
        crate::finish_keyset_page(
            rows,
            limit,
            PREFIX,
            |v| v.version.to_string(),
            |v| v.json(""),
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
        let bad = |msg: String| Answer::bad("invalid_query_value", msg);
        let (mut from, mut to) = (None, None);
        for (k, v) in query.split('&').filter_map(|p| p.split_once('=')) {
            if matches!(k, "from" | "to") {
                let Ok(n) = v.parse::<u64>() else {
                    return bad(format!("`{k}` must be a non-negative integer; got `{v}`"));
                };
                *(if k == "from" { &mut from } else { &mut to }) = Some(n);
            }
        }
        let (Some(from_v), Some(to_v)) = (from, to) else {
            return bad(
                "query parameters `from` and `to` (non-negative integers) are required".into(),
            );
        };
        let Some(a) = self.get(from_v) else {
            return unknown(from_v);
        };
        let Some(b) = self.get(to_v) else {
            return unknown(to_v);
        };
        let (mut added, mut removed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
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
        for list in [&mut added, &mut removed, &mut changed] {
            list.sort_unstable();
        }
        let qlist = |v: &[String]| v.iter().map(|g| quote(g)).collect::<Vec<_>>().join(",");
        let global_delta = if a.global_hooks != b.global_hooks {
            format!(
                r#","global_hooks":{{"from":[{}],"to":[{}]}}"#,
                qlist(&a.global_hooks),
                qlist(&b.global_hooks)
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

busbar_engine::impl_one! {
    fn unknown(version: u64) -> Answer { Answer::unknown(format!("config version {version} (pruned or never recorded)")) }
}

impl Admin {
    pub(crate) fn recorded_at(&self, who: &Who, answer: Answer, summary: &str, ver: u64) -> Answer {
        if answer.status < 300 {
            let hooks = crate::rlock(&self.hooks_store).clone();
            let globals = crate::control::global_hooks_of(&self.live().source.0);
            self.versions
                .record_with(ver, &who.principal, summary, hooks, globals);
        }
        answer
    }

    busbar_engine::impl_one! {
    pub(crate) async fn rollback(
        &self,
        who: &Who,
        request: &busbar_host::carriers::Request,
        expected_gen: Option<u64>,
        meta: (Option<&str>, Option<&str>, Option<&str>, Option<bool>),
    ) -> Answer {
        let body = request.body.as_slice();
        let resource = crate::control::rollback_audit_resource(body);
        let bad_why = match object(body) {
            None => Some("expected a JSON object".to_owned()),
            Some(ref doc) => if let Some(k) = crate::control::unknown_field(doc, &["version"]) {
                Some(format!("unknown field `{k}`, expected `version`"))
            } else if let Some(v) = doc.get("version") {
                if v.as_u64().is_none() { Some("invalid type for `version`: expected a non-negative integer".to_owned()) } else { None }
            } else {
                Some("missing field `version`".to_owned())
            }
        };
        if let Some(why) = bad_why {
            self.node.ledger().admin_config_meta_async("config.rollback", &resource, "rejected", &who.principal, None, meta).await;
            return Answer::bad("malformed_body", format!("invalid body: {why}"));
        }
        let version = object(body).and_then(|d| d.get("version")?.as_u64()).unwrap_or(0);
        let Some(target) = self.versions.get(version) else {
            self.node.ledger().admin_config_meta_async("config.rollback", &resource, "rejected", &who.principal, None, meta).await;
            return unknown(version);
        };
        let (gen, next) = match Box::pin(self.restore_hooks(&target.hooks, &target.global_hooks, Some(request), expected_gen)).await {
            Ok(v) => v,
            Err(refused) => {
                let out = if crate::keys::is_indeterminate(&refused) { "degraded" } else { "rejected" };
                self.node.ledger().admin_config_meta_async("config.rollback", &resource, out, &who.principal, None, meta).await;
                return refused;
            }
        };
        self.node.ledger().admin_config_meta_async("config.rollback", &resource, "applied", &who.principal, Some(gen), meta).await;
        self.versions.record_with(
            next,
            &who.principal,
            &format!("config.rollback to v{version}"),
            target.hooks,
            target.global_hooks,
        );
        let body = format!(r#"{{"restored_version":{version},"config_version":{next}}}"#);
        Answer::new(200, body).tagged(self.etag_of(gen))
    }

        pub(crate) fn hooks(&self, query: &str) -> Answer { const PREFIX: &str = "k1.hooks.."; let (limit, cursor) = match crate::parse_page_query(query, PREFIX, 200, &[]) { Ok(v) => v, Err(e) => return e }; let live_doc = yaml::from_str::<Value>(&self.live().source.0).unwrap_or(Value::Null); let store = crate::rlock(&self.hooks_store); let mut items: Vec<(&String, &Value)> = store.iter().filter(|(n, _)| cursor.as_deref().is_none_or(|a| n.as_str() > a)).map(|(n, c)| (n, c)).collect(); items.sort_by(|a, b| a.0.cmp(b.0)); items.truncate(limit.saturating_add(1)); crate::finish_keyset_page(items, limit, PREFIX, |(n, _)| (*n).clone(), |(n, c)| crate::control::hook_item_json_in(n, c, &live_doc)) }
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
