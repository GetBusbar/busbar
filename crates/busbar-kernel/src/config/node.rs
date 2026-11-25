// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The top-level `node:` section: the operator's name for this node. Restart to apply.

use serde::{Deserialize, Serialize};

/// The top-level `node:` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCfg {
    /// The node's stable identity as the operator names it (`node.id`). Absent: the identity the
    /// node's data directory keeps, minted at its first boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}
