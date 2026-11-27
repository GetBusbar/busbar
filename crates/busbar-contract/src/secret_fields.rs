// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DECLARED SECRET FIELDS: the settings paths a plugin's Statement names in `secret_refs`, as every

use serde_json::Value;
use zeroize::Zeroize;

/// The key of the marker a host writes where it took a value at a declared wildcard secret path
pub const SECRET_MARKER: &str = "$secret";

/// The segment that matches any object key or any array index.
pub const WILDCARD: &str = "*";

/// The single key that says "this object is the plugin's own data, not a reference":
pub const LITERAL_KEY: &str = "literal";

/// Whether the declared `path` has a `*` segment.
#[must_use]
pub fn is_wildcard(path: &str) -> bool {
    path.split('.').any(|s| s == WILDCARD)
}

/// Whether `v` is a secret reference by shape: an object that reads as a
#[must_use]
pub fn is_reference(v: &Value) -> bool {
    v.is_object()
        && <crate::secret_ref::SecretRef as serde::Deserialize>::deserialize(
            crate::plugin_settings::Tree(v.clone()),
        )
        .is_ok()
}

/// Whether the declared `path` names the position `at` (its segments, an array index in decimal).
#[must_use]
pub fn covers(path: &str, at: &[String]) -> bool {
    let segs: Vec<&str> = path.split('.').collect();
    segs.len() == at.len()
        && segs
            .iter()
            .zip(at)
            .all(|(s, a)| *s == WILDCARD || *s == a.as_str())
}

/// The first position (`.`-joined) in the settings OBJECT `settings` that holds a secret
/// reference no path in `declared` covers. The root's own keys always name settings, so the root
/// itself is never read as a reference or a `{literal: ..}` wrapper. A single value (a slot, such
/// as one selected field) goes to [`slot_holds_reference`], never here: this walker would skip
/// that slot's own shape.
#[must_use]
pub fn undeclared_settings_reference(settings: &Value, declared: &[String]) -> Option<String> {
    fn walk(v: &Value, at: &mut Vec<String>, declared: &[String]) -> Option<String> {
        if !at.is_empty() && is_reference(v) {
            return (!declared.iter().any(|p| covers(p, at))).then(|| at.join("."));
        }
        match v {
            Value::Object(m) if !at.is_empty() && m.len() == 1 && m.contains_key(LITERAL_KEY) => {
                None
            }
            Value::Object(m) => m.iter().find_map(|(k, item)| {
                at.push(k.clone());
                let found = walk(item, at, declared);
                at.pop();
                found
            }),
            Value::Array(a) => a.iter().enumerate().find_map(|(i, item)| {
                at.push(i.to_string());
                let found = walk(item, at, declared);
                at.pop();
                found
            }),
            _ => None,
        }
    }
    walk(settings, &mut Vec::new(), declared)
}

/// Whether the single VALUE `value` (a slot, not a settings object), or anything inside it, is a
/// secret reference or a `{literal: ..}` wrapper. Unlike [`undeclared_settings_reference`], the
/// root is judged too, and an escape is refused rather than crossed: a slot that must hold plain
/// configuration holds neither.
#[must_use]
pub fn slot_holds_reference(value: &Value) -> bool {
    if is_reference(value) {
        return true;
    }
    match value {
        Value::Object(m) => {
            (m.len() == 1 && m.contains_key(LITERAL_KEY)) || m.values().any(slot_holds_reference)
        }
        Value::Array(a) => a.iter().any(slot_holds_reference),
        _ => false,
    }
}

/// The refusal for a secret reference at `field` (the operator's path to it) in the settings of
#[must_use]
pub fn undeclared_refusal(field: &str, plugin: &str) -> String {
    format!(
        "{field}: this setting holds a secret reference, but \
         the plugin '{plugin}' did not declare it as a secret, so busbar will not resolve a secret \
         into it; write the value itself here instead (or, if the object is the plugin's own data, \
         wrap it as {{ literal: … }})"
    )
}

/// The first position (`.`-joined) a declared path names, EXACT or WILDCARD, whose value in `tree` is
#[must_use]
pub fn declared_literal(tree: &Value, declared: &[String]) -> Option<String> {
    declared.iter().find_map(|path| {
        positions(tree, path, PathView::Authored, |value, view| {
            !value.is_null() && (view == PathView::Escaped || !is_reference(value))
        })
        .first()
        .map(|at| at.join("."))
    })
}

/// The refusal for a literal at `field` (the operator's path to it), a position `plugin` declares
#[must_use]
pub fn declared_literal_refusal(field: &str, plugin: &str) -> String {
    format!(
        "{field}: the plugin '{plugin}' declares this setting secret; {}",
        crate::secret_ref::INLINE_LITERAL_REFUSAL
    )
}

/// The first path the reference-capable list `reference` names that the secret list `secret` also
#[must_use]
pub fn contradiction(secret: &[String], reference: &[String]) -> Option<String> {
    reference.iter().find(|p| secret.contains(p)).cloned()
}

/// The refusal for a Statement of `plugin` naming `path` both secret and reference-capable.
#[must_use]
pub fn contradiction_refusal(path: &str, plugin: &str) -> String {
    format!(
        "the plugin '{plugin}' declares the settings path '{path}' both secret and \
         reference-capable (not secret); a field is one or the other, so its Statement is refused"
    )
}

/// Every position (its segments) under `tree` that a `reference` path names, that holds a secret
#[must_use]
pub fn reference_positions(
    tree: &Value,
    secret: &[String],
    reference: &[String],
) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    for path in reference {
        for at in declared_references(tree, path) {
            if !secret.iter().any(|s| covers(s, &at)) && !out.contains(&at) {
                out.push(at);
            }
        }
    }
    out
}

/// RESOLVE the REFERENCE-CAPABLE positions of `tree` in place: each secret
pub fn resolve_references(
    tree: &mut Value,
    secret: &[String],
    reference: &[String],
    mut resolve: impl FnMut(&str, &crate::secret_ref::SecretRef) -> Result<String, String>,
) -> Result<(), String> {
    for at in reference_positions(tree, secret, reference) {
        let field = at.join(".");
        let Some(slot) = at_mut(tree, &at) else {
            continue;
        };
        let Ok(r) = <crate::secret_ref::SecretRef as serde::Deserialize>::deserialize(
            crate::plugin_settings::Tree(slot.clone()),
        ) else {
            continue;
        };
        *slot = Value::String(resolve(&field, &r)?);
    }
    Ok(())
}

/// RESOLVE a plugin's settings `tree` as the kernel does before they cross the ABI: a reference
pub fn resolve_declared(
    tree: &mut Value,
    declared: &[String],
    plugin: &str,
    resolve: impl FnMut(&str, &crate::secret_ref::SecretRef) -> Result<String, String>,
) -> Result<(), String> {
    resolve_declared_fields(tree, declared, &[], plugin, resolve)
}

/// [`resolve_declared`] with the plugin's REFERENCE-CAPABLE, NOT-SECRET paths `reference` beside
pub fn resolve_declared_fields(
    tree: &mut Value,
    declared: &[String],
    reference: &[String],
    plugin: &str,
    mut resolve: impl FnMut(&str, &crate::secret_ref::SecretRef) -> Result<String, String>,
) -> Result<(), String> {
    if let Some(path) = contradiction(declared, reference) {
        return Err(contradiction_refusal(&path, plugin));
    }
    if let Some(at) = undeclared_settings_reference(tree, &[declared, reference].concat()) {
        return Err(undeclared_refusal(&format!("settings.{at}"), plugin));
    }
    if let Some(at) = declared_literal(tree, declared) {
        return Err(declared_literal_refusal(&format!("settings.{at}"), plugin));
    }
    for path in declared {
        for at in declared_references(tree, path) {
            let field = at.join(".");
            let Some(slot) = at_mut(tree, &at) else {
                continue;
            };
            let Ok(r) = <crate::secret_ref::SecretRef as serde::Deserialize>::deserialize(
                crate::plugin_settings::Tree(slot.clone()),
            ) else {
                continue;
            };
            *slot = Value::String(resolve(&field, &r)?);
        }
    }
    resolve_references(tree, declared, reference, &mut resolve)
}

/// LEND the declared secrets out of `block` (see the module docs). `keep_exact`: an exact path's
pub fn lend<T: Zeroize, E>(
    block: &mut Value,
    paths: &[String],
    keep_exact: bool,
    mut exact: impl FnMut(&str, Option<Value>) -> Result<T, E>,
    mut wild: impl FnMut(&str, Value) -> Result<T, E>,
) -> Result<Vec<T>, E> {
    let mut out: Vec<T> = Vec::new();
    let mut run = || -> Result<(), E> {
        for path in paths.iter().filter(|p| !is_wildcard(p)) {
            let taken = if keep_exact {
                at_mut(
                    block,
                    &path.split('.').map(str::to_owned).collect::<Vec<_>>(),
                )
                .cloned()
            } else {
                take_path(block, path)
            };
            out.push(exact(path, taken)?);
        }
        for path in paths.iter().filter(|p| is_wildcard(p)) {
            let found = positions(block, path, PathView::Stored, |value, _| {
                value.is_string() || is_reference(value)
            });
            for at in found {
                let Some(slot) = at_mut(block, &at) else {
                    continue;
                };
                let marker = serde_json::json!({ SECRET_MARKER: out.len() });
                let value = std::mem::replace(slot, marker);
                out.push(wild(&at.join("."), value)?);
            }
        }
        Ok(())
    };
    match run() {
        Ok(()) => Ok(out),
        Err(e) => {
            out.iter_mut().for_each(Zeroize::zeroize);
            Err(e)
        }
    }
}

/// Every position (its segments) under `v` that the declared `path` names and that holds a secret
#[must_use]
pub fn declared_references(v: &Value, path: &str) -> Vec<Vec<String>> {
    positions(v, path, PathView::Authored, |value, view| {
        view == PathView::Authored && is_reference(value)
    })
}

/// The value at the position `at` of `v`, to change it.
pub fn value_at_mut<'v>(v: &'v mut Value, at: &[String]) -> Option<&'v mut Value> {
    at_mut(v, at)
}

/// Remove and answer the value at the exact `.`-separated `path` of `v`, if set. An array
fn take_path(v: &mut Value, path: &str) -> Option<Value> {
    let (parent, last) = match path.rsplit_once('.') {
        Some((head, last)) => (
            at_mut(v, &head.split('.').map(str::to_owned).collect::<Vec<_>>())?,
            last,
        ),
        None => (v, path),
    };
    match parent {
        Value::Object(m) => m.remove(last),
        Value::Array(a) => a
            .get_mut(busbar_plugin_sdk::json::pointer_index(last)?)
            .map(Value::take),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathView {
    Authored,
    // An escape was crossed. Every descendant is owner data, even a reference-shaped object.
    Escaped,
    // Lending takes physical slots, including ordinary members named 'literal' in owner data.
    Stored,
}

fn positions(
    value: &Value,
    path: &str,
    view: PathView,
    accept: impl Fn(&Value, PathView) -> bool,
) -> Vec<Vec<String>> {
    let mut found = Vec::new();
    named(
        value,
        &path.split('.').collect::<Vec<_>>(),
        &mut Vec::new(),
        view,
        &mut |value, at, view| {
            if accept(value, view) {
                found.push(at.to_vec());
            }
        },
    );
    found
}

// Follow the declared path in the shape the owner receives. A singleton literal marker adds
// no path segment, and only the first escape outside an escaped subtree has host meaning.
fn named(
    mut value: &Value,
    segments: &[&str],
    at: &mut Vec<String>,
    mut view: PathView,
    visit: &mut impl FnMut(&Value, &[String], PathView),
) {
    let Some((head, rest)) = segments.split_first() else {
        visit(value, at, view);
        return;
    };
    if view == PathView::Authored && !at.is_empty() {
        if let Some(inner) = value
            .as_object()
            .filter(|m| m.len() == 1)
            .and_then(|m| m.get(LITERAL_KEY))
        {
            value = inner;
            view = PathView::Escaped;
        }
    }
    let mut step = |k: String, item: &Value| {
        at.push(k);
        named(item, rest, at, view, visit);
        at.pop();
    };
    match value {
        Value::Object(m) => {
            for (k, item) in m {
                if *head == WILDCARD || *head == k.as_str() {
                    step(k.clone(), item);
                }
            }
        }
        Value::Array(a) => {
            for (i, item) in a.iter().enumerate() {
                let k = i.to_string();
                if *head == WILDCARD || *head == k.as_str() {
                    step(k, item);
                }
            }
        }
        _ => {}
    }
}

/// The value at the matched position `at`.
fn at_mut<'v>(v: &'v mut Value, at: &[String]) -> Option<&'v mut Value> {
    at.iter().try_fold(v, |v, k| match v {
        Value::Object(m) => m.get_mut(k),
        Value::Array(a) => busbar_plugin_sdk::json::pointer_index(k).and_then(|i| a.get_mut(i)),
        _ => None,
    })
}

#[cfg(test)]
#[path = "tests/secret_fields_tests.rs"]
mod tests;
