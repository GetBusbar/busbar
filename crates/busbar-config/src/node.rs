// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The top-level `node:` section (rc1's `NodeCfg`): the operator's name for this node, `node.id`, its stable identity.
//! Restart to apply. Judged where the document is read, so `--validate` and boot refuse the same values.

use busbar_errors::Refusal;
use busbar_plugin_sdk::yaml::prelude::*;

use crate::Settled;

/// rc1's NODE_ID_INVALID.
const NODE_ID_INVALID: u16 = 1058;
/// The longest `node.id`.
pub const MAX_LEN: usize = 63;
/// The spellings of generated identities (an incarnation, a minted stable identity): an operator `node.id` never
/// takes one.
const GENERATED_PREFIXES: [&str; 2] = ["node_", "nid_"];

/// rc1's `check_operator_id`: 1 to [`MAX_LEN`] characters of `[a-z0-9-]`, alphanumeric first and last, with no
/// generated prefix. The refusal is coded BUSBAR-1058.
///
/// # Errors
/// The refusal line.
pub fn check_id(id: &str) -> Result<(), String> {
    let refuse = |text: String| Refusal::new(NODE_ID_INVALID, text).to_string();
    if let Some(prefix) = GENERATED_PREFIXES.iter().find(|p| id.starts_with(**p)) {
        return Err(refuse(format!(
            "node.id {id:?} starts with `{prefix}`, which is reserved for the identities the engine generates \
             (`node_` an incarnation, `nid_` a minted stable identity); name the node without it"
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

/// `node.id` as rc1's reader takes it into a string: a scalar is its text (a plain YAML 1.2 scalar reads as a string
/// for a string field); a collection is serde's type refusal, named as serde names it.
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
    let node = doc.get("node").and_then(Value::as_mapping);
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
        let doc = crate::load::document(&self.source.0).ok()?;
        let value = doc.get("node")?.get("id")?;
        let id = text(value).ok()?;
        check_id(&id).is_ok().then_some(id)
    }
}
