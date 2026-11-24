// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE GRANTS OF A GROUP A PLANE RENAMED (the grant-rename rule). A plane's migrate may rename a 1.5.5
//! group whose name became one of the plane's own block keys (a group named
//! `discovery` written back under a free name), never refusing it. 1.5.5 stored key grants and
//! role bindings name groups by name, so the same migration rewrites each grant of the old name to
//! the new one: the grant reaches exactly the group it reached, and nothing else.
//!
//! Core names no plane and reads no plane's naming rule: a rename is what the settled answer shows
//! against the block core handed the plane. A group (an entry holding `members`, core's group
//! rule) the answer no longer holds as a group, and exactly one group the answer adds whose name
//! starts with the old name and `_` and whose value is the old group's, word for word. Anything
//! less certain is no rename: its grants are left as written, and reach nothing (deny by default).
//!
//! A grant naming a rename's new name, which no 1.5.5 group held (the plane picks a free name), is
//! removed: it reached nothing in 1.5.5 and is never handed the renamed group.

use busbar_contract::member_set::SET_MEMBERS_KEY;
use busbar_contract::section::PLANE_RESERVED_WORDS;
use busbar_contract::yaml::{self, MappingExt, Pairs, Value, ValueExt};

use crate::migrate_1_6::{escape_control, EVERY};

/// One renamed group: `(1.5.5 name, written name)`.
pub(crate) type Renamed = (String, String);

/// Whether `entry` is a group by core's rule (a mapping holding `members`).
fn is_group(entry: &Value) -> bool {
    entry
        .as_mapping()
        .is_some_and(|fields| fields.contains_key(SET_MEMBERS_KEY))
}

/// The groups of `block` by name, core's reserved words skipped.
fn groups(block: &Pairs) -> Vec<(&str, &Value)> {
    block
        .iter()
        .filter_map(|(name, entry)| Some((name.as_str()?, entry)))
        .filter(|(name, entry)| !PLANE_RESERVED_WORDS.contains(name) && is_group(entry))
        .collect()
}

/// The groups the settled block `after` renamed from the block `before` core handed the plane.
pub(crate) fn renamed(before: &Pairs, after: &Pairs) -> Vec<Renamed> {
    let was = groups(before);
    let now = groups(after);
    let mut out: Vec<Renamed> = Vec::new();
    for (old, entry) in &was {
        if now.iter().any(|(name, _)| name == old) {
            continue;
        }
        let prefix = format!("{old}_");
        let mut found = now.iter().filter(|(name, value)| {
            name.starts_with(&prefix)
                && !before.contains_key(*name)
                && yaml::same_tree(value, entry)
        });
        if let (Some((new, _)), None) = (found.next(), found.next()) {
            out.push(((*old).to_owned(), (*new).to_owned()));
        }
    }
    // A written name two old names would share is no certain rename for either.
    let shared: Vec<String> = out
        .iter()
        .filter(|(_, new)| out.iter().filter(|(_, other)| other == new).count() > 1)
        .map(|(_, new)| new.clone())
        .collect();
    out.retain(|(_, new)| !shared.contains(new));
    out
}

/// `names` (one group grant, in order) after `renamed`: an old name becomes its new name, a new name
/// stated as written is removed (it named no 1.5.5 group), every other name (`*` included) is kept,
/// and a name stated twice is kept once. `None` when nothing changes.
#[must_use]
pub(crate) fn grant_after(names: &[&str], renamed: &[Renamed]) -> Option<Vec<String>> {
    if renamed.is_empty() {
        return None;
    }
    let mut out: Vec<String> = Vec::with_capacity(names.len());
    let mut changed = false;
    for name in names {
        let name = *name;
        if name == EVERY {
            if !out.iter().any(|kept| kept == name) {
                out.push(name.to_owned());
            }
            continue;
        }
        let written = if let Some((_, new)) = renamed.iter().find(|(old, _)| old == name) {
            changed = true;
            new.as_str()
        } else if renamed.iter().any(|(_, new)| new == name) {
            changed = true;
            continue;
        } else {
            name
        };
        if out.iter().any(|kept| kept == written) {
            changed = true;
        } else {
            out.push(written.to_owned());
        }
    }
    changed.then_some(out)
}

/// Every role binding's grant `field` in `root` after `renamed`, with one report line naming the
/// bindings rewritten. `field` is the grant field of the plane whose block the answer renamed the
/// groups in (`allowed_<root term>`); core spells none.
pub(crate) fn rewrite_bindings(
    root: &mut Pairs,
    field: &str,
    renamed: &[Renamed],
    report: &mut Vec<String>,
) {
    if renamed.is_empty() {
        return;
    }
    let Some(Value::Map(auth)) = root.get_key_mut("auth") else {
        return;
    };
    let Some(Value::Map(bindings)) = auth.get_key_mut("role_bindings") else {
        return;
    };
    let mut rewritten: Vec<String> = Vec::new();
    for (provider, roles) in bindings.iter_mut() {
        let (Some(provider), Value::Map(roles)) = (provider.as_str(), roles) else {
            continue;
        };
        for (role, binding) in roles.iter_mut() {
            let (Some(role), Value::Map(fields)) = (role.as_str(), binding) else {
                continue;
            };
            let Some(Value::Array(grant)) = fields.get_key_mut(field) else {
                continue;
            };
            let Some(names) = grant
                .iter()
                .map(Value::as_str)
                .collect::<Option<Vec<&str>>>()
            else {
                continue;
            };
            let Some(after) = grant_after(&names, renamed) else {
                continue;
            };
            *grant = after
                .iter()
                .map(|name| Value::from(name.as_str()))
                .collect();
            rewritten.push(format!(
                "{}.\"{}\"",
                escape_control(provider),
                escape_control(role)
            ));
        }
    }
    if !rewritten.is_empty() {
        let pairs: Vec<String> = renamed
            .iter()
            .map(|(old, new)| format!("`{}` → `{}`", escape_control(old), escape_control(new)))
            .collect();
        report.push(format!(
            "auth.role_bindings: `{field}` rewritten on {} for the groups the plane renamed \
             ({}): each binding reaches exactly the groups it reached in 1.5.5",
            rewritten.join(", "),
            pairs.join(", ")
        ));
    }
}
