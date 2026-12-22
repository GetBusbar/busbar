// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Every breaking change a head OpenAPI document makes to what a base document promised.
//!
//! Additive-only (ADMIN-API-1.6 r5 section 0.1): new paths, operations, statuses, optional request
//! fields, response fields and enum values are allowed. These fail: a removed path, operation,
//! `operationId`, response status, parameter or property; a request property or parameter made
//! required; a response property no longer guaranteed; an enum value removed; a request type, enum or
//! `additionalProperties` that accepts less; a response type, schema or `additionalProperties` that
//! promises less; a raised `x-busbar-required-scope`. Every local `$ref` is followed (schemas once
//! per pair, so a recursive schema terminates); `allOf`, `anyOf` and `oneOf` are compared branch by
//! branch. A base document without paths is itself a finding: nothing was compared.

use std::collections::BTreeSet;

use busbar_contract::json;

const METHODS: [&str; 6] = ["get", "put", "post", "delete", "patch", "head"];
/// The longest `$ref` chain followed, so an alias cycle ends.
const MAX_HOPS: usize = 16;

/// Which way a schema is used: a request must still accept what it accepted, a response must still
/// promise what it promised.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Request,
    Response,
}

/// Every breaking change `head` makes to what `base` promised; empty when `head` is additive.
pub(crate) fn breaking_changes(base: &json::Value, head: &json::Value) -> Vec<String> {
    let mut walk = Walk {
        base,
        head,
        seen: BTreeSet::new(),
        out: Vec::new(),
    };
    walk.paths();
    walk.out.sort();
    walk.out.dedup();
    walk.out
}

struct Walk<'a> {
    base: &'a json::Value,
    head: &'a json::Value,
    seen: BTreeSet<(String, String, bool)>,
    out: Vec<String>,
}

fn scope_rank(scope: &str) -> u8 {
    match scope {
        "read-only" => 0,
        _ => 1,
    }
}

fn strings(value: &json::Value) -> BTreeSet<String> {
    match (value.as_str(), value.as_array()) {
        (Some(one), _) => BTreeSet::from([one.to_owned()]),
        (None, Some(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect(),
        _ => BTreeSet::new(),
    }
}

fn text(value: &json::Value) -> String {
    json::to_string_pretty(value).unwrap_or_default()
}

/// Whether a schema position accepts anything: absent, `true` or `{}`.
fn open(schema: Option<&json::Value>) -> bool {
    schema.is_none_or(|s| s.as_bool() == Some(true) || s.as_object().is_some_and(|o| o.is_empty()))
}

/// What names a parameter: its place and its name.
fn key(parameter: &json::Value) -> (&str, &str) {
    let word = |name: &str| parameter.get(name).and_then(|v| v.as_str()).unwrap_or("");
    (word("in"), word("name"))
}

impl<'a> Walk<'a> {
    fn paths(&mut self) {
        let paths = self.base.get("paths").and_then(|paths| paths.as_object());
        let Some(paths) = paths.filter(|paths| !paths.is_empty()) else {
            self.out
                .push("base document has no paths: nothing was compared".to_owned());
            return;
        };
        for (path, item) in paths.iter() {
            let Some(new_item) = self.head.get("paths").and_then(|paths| paths.get(path)) else {
                self.out.push(format!("{path}: path removed"));
                continue;
            };
            for method in METHODS {
                let Some(old) = item.get(method) else {
                    continue;
                };
                let at = format!("{method} {path}");
                match new_item.get(method) {
                    Some(new) => {
                        self.operation(&at, old, new);
                        let olds = Self::parameter_list(self.base, item, old);
                        let news = Self::parameter_list(self.head, new_item, new);
                        self.parameters(&at, &olds, &news);
                    }
                    None => self.out.push(format!("{at}: operation removed")),
                }
            }
        }
    }

    fn operation(&mut self, at: &str, old: &json::Value, new: &json::Value) {
        if let Some(was) = old.get("operationId").and_then(|v| v.as_str()) {
            match new.get("operationId").and_then(|v| v.as_str()) {
                Some(now) if now != was => self
                    .out
                    .push(format!("{at}: operationId changed from {was} to {now}")),
                None => self.out.push(format!("{at}: operationId {was} removed")),
                _ => {}
            }
        }
        if let (Some(was), Some(now)) = (
            old.get("x-busbar-required-scope").and_then(|v| v.as_str()),
            new.get("x-busbar-required-scope").and_then(|v| v.as_str()),
        ) {
            if scope_rank(now) > scope_rank(was) {
                self.out
                    .push(format!("{at}: required scope raised from {was} to {now}"));
            }
        }
        self.request_body(at, old, new);
        self.responses(at, old, new);
    }

    /// An operation's own parameters, then each one of its path item that it does not override.
    fn parameter_list<'v>(
        doc: &'v json::Value,
        item: &'v json::Value,
        operation: &'v json::Value,
    ) -> Vec<&'v json::Value> {
        let mut list: Vec<&'v json::Value> = Vec::new();
        for owner in [operation, item] {
            let own = owner.get("parameters").and_then(|v| v.as_array());
            for parameter in own.into_iter().flatten() {
                let parameter = Self::resolve(doc, parameter).0;
                if !list.iter().any(|known| key(known) == key(parameter)) {
                    list.push(parameter);
                }
            }
        }
        list
    }

    fn parameters(&mut self, at: &str, olds: &[&json::Value], news: &[&json::Value]) {
        let required = |p: &json::Value| p.get("required").and_then(|v| v.as_bool()) == Some(true);
        for was in olds {
            let (place, name) = key(was);
            match news.iter().find(|now| key(now) == (place, name)) {
                None => self
                    .out
                    .push(format!("{at}: parameter {name} ({place}) removed")),
                Some(now) => {
                    if required(now) && !required(was) {
                        self.out
                            .push(format!("{at}: parameter {name} became required"));
                    }
                    let at = format!("{at}: parameter {name}");
                    self.carried(&at, was, now, Direction::Request);
                }
            }
        }
        for now in news {
            if required(now) && !olds.iter().any(|was| key(was) == key(now)) {
                self.out
                    .push(format!("{at}: new parameter {} is required", key(now).1));
            }
        }
    }

    /// Compare the `schema` members of two carriers: a parameter or a media type.
    fn carried(&mut self, at: &str, old: &json::Value, new: &json::Value, dir: Direction) {
        let (was, now) = (old.get("schema"), new.get("schema"));
        if let (Some(was), Some(now)) = (was, now) {
            self.schema(at, was, now, dir);
        } else if dir == Direction::Response && !open(was) {
            self.out.push(format!("{at}: schema removed"));
        } else if dir == Direction::Request && !open(now) {
            self.out.push(format!("{at}: schema added"));
        }
    }

    fn request_body(&mut self, at: &str, old: &json::Value, new: &json::Value) {
        let (base, head) = (self.base, self.head);
        let was = old
            .get("requestBody")
            .map(|body| Self::resolve(base, body).0);
        let now = new
            .get("requestBody")
            .map(|body| Self::resolve(head, body).0);
        let Some(now) = now else {
            if was.is_some() {
                self.out.push(format!("{at}: request body removed"));
            }
            return;
        };
        let required = |b: &json::Value| b.get("required").and_then(|v| v.as_bool()) == Some(true);
        if required(now) && !was.is_some_and(required) {
            self.out.push(format!("{at}: request body became required"));
        }
        if let Some(was) = was {
            self.content(&format!("{at}: request body"), was, now, Direction::Request);
        }
    }

    fn responses(&mut self, at: &str, old: &json::Value, new: &json::Value) {
        let (base, head) = (self.base, self.head);
        let Some(old) = old.get("responses").and_then(|v| v.as_object()) else {
            return;
        };
        for (status, was) in old.iter() {
            match new.get("responses").and_then(|r| r.get(status)) {
                None => self.out.push(format!("{at}: response {status} removed")),
                Some(now) => {
                    self.content(
                        &format!("{at}: response {status}"),
                        Self::resolve(base, was).0,
                        Self::resolve(head, now).0,
                        Direction::Response,
                    );
                }
            }
        }
    }

    fn content(&mut self, at: &str, old: &json::Value, new: &json::Value, dir: Direction) {
        let Some(media) = old.get("content").and_then(|v| v.as_object()) else {
            return;
        };
        for (kind, was) in media.iter() {
            match new.get("content").and_then(|c| c.get(kind)) {
                None => self.out.push(format!("{at}: media type {kind} removed")),
                Some(now) => self.carried(at, was, now, dir),
            }
        }
    }

    /// The node a chain of local `$ref`s ends at, with the last reference followed; the node itself
    /// without one.
    fn resolve<'v>(
        doc: &'v json::Value,
        mut node: &'v json::Value,
    ) -> (&'v json::Value, Option<String>) {
        let mut name = None;
        for _ in 0..MAX_HOPS {
            let reference = node.get("$ref").and_then(|v| v.as_str());
            let Some(pointer) = reference.and_then(|r| r.strip_prefix('#')) else {
                break;
            };
            let Some(target) = json::pointer(doc, pointer) else {
                break;
            };
            (node, name) = (target, Some(pointer.to_owned()));
        }
        (node, name)
    }

    fn schema(&mut self, at: &str, old: &json::Value, new: &json::Value, dir: Direction) {
        let (base, head) = (self.base, self.head);
        let ((old, old_name), (new, new_name)) =
            (Self::resolve(base, old), Self::resolve(head, new));
        if let (Some(a), Some(b)) = (old_name, new_name) {
            if !self.seen.insert((a, b, dir == Direction::Request)) {
                return;
            }
        }
        let (was, now) = (strings(&old["type"]), strings(&new["type"]));
        // Every type of `given` must be one `allowed` holds; an empty set is any type.
        let (given, allowed) = match dir {
            Direction::Request => (&was, &now),
            Direction::Response => (&now, &was),
        };
        if !allowed.is_empty() && (given.is_empty() || !given.is_subset(allowed)) {
            let show = |types: &BTreeSet<String>| match types.is_empty() {
                true => "any".to_owned(),
                false => types.iter().cloned().collect::<Vec<_>>().join("|"),
            };
            self.out.push(format!(
                "{at}: type changed from {} to {}",
                show(&was),
                show(&now)
            ));
        }
        match (
            old.get("enum").and_then(|v| v.as_array()),
            new.get("enum").and_then(|v| v.as_array()),
        ) {
            (Some(was), Some(now)) => {
                for value in was {
                    if !now.iter().any(|candidate| candidate == value) {
                        self.out
                            .push(format!("{at}: enum value {} removed", text(value).trim()));
                    }
                }
            }
            (None, Some(_)) if dir == Direction::Request => {
                self.out.push(format!("{at}: enum restriction added"));
            }
            _ => {}
        }
        if let Some(properties) = old.get("properties").and_then(|v| v.as_object()) {
            for (name, was) in properties.iter() {
                match new.get("properties").and_then(|p| p.get(name)) {
                    None => self.out.push(format!("{at}: property {name} removed")),
                    Some(now) => self.schema(&format!("{at}.{name}"), was, now, dir),
                }
            }
        }
        let required = |schema: &json::Value| strings(&schema["required"]);
        let (was, now) = (required(old), required(new));
        match dir {
            Direction::Request => {
                for name in now.difference(&was) {
                    self.out
                        .push(format!("{at}: property {name} became required"));
                }
            }
            Direction::Response => {
                for name in was.difference(&now) {
                    self.out
                        .push(format!("{at}: property {name} is no longer required"));
                }
            }
        }
        if let (Some(was), Some(now)) = (old.get("items"), new.get("items")) {
            self.schema(&format!("{at}[]"), was, now, dir);
        }
        let extra = "additionalProperties";
        match (old.get(extra), new.get(extra)) {
            (Some(was), Some(now)) if was.is_object() && now.is_object() => {
                self.schema(&format!("{at}{{*}}"), was, now, dir);
            }
            (was, now) => {
                let narrower = match dir {
                    Direction::Request => !open(now),
                    Direction::Response => !open(was) && open(now),
                };
                if narrower && was.and_then(|v| v.as_bool()) != Some(false) {
                    self.out.push(format!("{at}: {extra} changed incompatibly"));
                }
            }
        }
        for combinator in ["allOf", "anyOf", "oneOf"] {
            let was = old.get(combinator).and_then(|v| v.as_array());
            let now = new.get(combinator).and_then(|v| v.as_array());
            let restricted = match (was, now) {
                (None, Some(_)) => Some(Direction::Request),
                (Some(_), None) => Some(Direction::Response),
                (Some(a), Some(b)) if a.len() != b.len() => {
                    let narrows = if combinator == "allOf" {
                        b.len() > a.len()
                    } else {
                        b.len() < a.len()
                    };
                    Some(if narrows {
                        Direction::Request
                    } else {
                        Direction::Response
                    })
                }
                _ => None,
            };
            if restricted == Some(dir) {
                self.out
                    .push(format!("{at}: {combinator} branches changed incompatibly"));
            }
            if let (Some(was), Some(now)) = (was, now) {
                for (index, (was, now)) in was.iter().zip(now).enumerate() {
                    self.schema(&format!("{at}.{combinator}[{index}]"), was, now, dir);
                }
            }
        }
    }
}
