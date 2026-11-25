// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The top-level `node:` section: the operator's name for this node. Restart to apply.

use serde::{Deserialize, Deserializer, Serialize};

/// The top-level `node:` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCfg {
    /// The node's stable identity as the operator names it (`node.id`): 1 to 63 characters of
    /// `[a-z0-9-]`, alphanumeric first and last, never `node_` or `nid_` first (BUSBAR-1058).
    /// Absent: the identity the node's data directory keeps, minted at its first boot. A value
    /// other than the kept identity refuses the boot (BUSBAR-1059).
    #[serde(
        default,
        deserialize_with = "read_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub id: Option<String>,
}

/// `node.id`, judged where the document is read, so `--validate`, boot and the admin document
/// edit refuse the same values. A type error is the reader's own (the grammar walk sees a string).
fn read_id<'de, D: Deserializer<'de>>(input: D) -> Result<Option<String>, D::Error> {
    use serde::de::Error as _;
    let Some(id) = Option::<String>::deserialize(input)? else {
        return Ok(None);
    };
    crate::persistence::node_identity::check_operator_id(&id).map_err(D::Error::custom)?;
    Ok(Some(id))
}
