// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Top-level `node:` section validation (`node.id`).

use busbar_host::errors::Refusal;
use busbar_plugin_sdk::yaml::prelude::*;

use crate::Settled;

const NODE_ID_INVALID: u16 = 1058;
pub const MAX_LEN: usize = 63;
// Reserved prefixes for auto-generated node identities.
const GENERATED_PREFIXES: [&str; 2] = ["node_", "nid_"];
/// The audit chain a 1.5.5 store carried: closed at the upgrade, never written to again.
const CLOSED_CHAIN: &str = "admin";

/// Validates an operator `node.id`: 1..=[`MAX_LEN`] chars of `[a-z0-9-]`, alphanumeric ends, no generated prefix.
pub fn check_id(id: &str) -> Result<(), String> {
    let refuse = |text: String| Refusal::new(NODE_ID_INVALID, text).to_string();
    if let Some(prefix) = GENERATED_PREFIXES.iter().find(|p| id.starts_with(**p)) {
        return Err(refuse(format!(
            "node.id {id:?} starts with `{prefix}`, which is reserved for the identities the engine generates \
             (`node_` an incarnation, `nid_` a minted stable identity); name the node without it"
        )));
    }
    if id == CLOSED_CHAIN {
        return Err(refuse(format!(
            "node.id {id:?} is reserved for the closed audit chain a 1.5.5 store carried; name the node anything else"
        )));
    }
    let alphanumeric = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let bytes = id.as_bytes();
    let admitted = (1..=MAX_LEN).contains(&bytes.len())
        && bytes.iter().all(|&c| alphanumeric(c) || c == b'-')
        && bytes.first().copied().is_some_and(alphanumeric)
        && bytes.last().copied().is_some_and(alphanumeric);
    if admitted {
        return Ok(());
    }
    Err(refuse(format!(
        "node.id {id:?} is not a node id: it takes 1 to {MAX_LEN} characters of lowercase letters, digits and `-`, \
         starting and ending with a letter or a digit"
    )))
}

fn text(value: &Value) -> Result<String, &'static str> {
    match value {
        Value::Text(text) => Ok(text.clone()),
        Value::Integer(n) => Ok(i128::from(*n).to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        Value::Float(f) => Ok(f.to_string()),
        Value::Tag(_, inner) => text(inner),
        Value::Array(_) => Err("sequence"),
        _ => Err("map"),
    }
}

/// The `node:` section's refusals: a key other than `id` (serde's words), and an `id` outside its grammar.
pub(crate) fn judge(doc: &Value, out: &mut Vec<String>) {
    let stated = doc.get("node").filter(|v| !v.is_null());
    let node = stated.and_then(Value::as_mapping);
    if stated.is_some() && node.is_none() {
        out.push("node must be a mapping such as `{ id: edge-1 }`".into());
    }
    for (key, value) in node.into_iter().flatten() {
        match key.as_str().unwrap_or_default() {
            "id" if value.is_null() => {}
            "id" => match text(value) {
                Ok(id) => out.extend(check_id(&id).err()),
                Err(found) => {
                    out.push(format!("node.id: invalid type: {found}, expected a string"))
                }
            },
            other => out.push(format!("node: unknown field `{other}`, expected `id`")),
        }
    }
}

impl Settled {
    /// The operator's `node.id`, when the document names one: the stable identity this node boots as (with a data
    /// directory, it must equal the identity kept there, BUSBAR-1059).
    pub fn node_id(&self) -> Option<String> {
        let doc = self.document();
        let value = doc.get("node")?.get("id")?;
        let id = text(value).ok()?;
        check_id(&id).is_ok().then_some(id)
    }
}
