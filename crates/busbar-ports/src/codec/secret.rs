// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Secret request encoders and describe decoders mapping SDK items onto [`SugarDecl`].

use std::sync::Arc;

use busbar_plugin_sdk::host_side::codec::secret as sdk;
use busbar_plugin_sdk::records::{RecErr, Records};

use crate::secret::SugarDecl;

pub use busbar_plugin_sdk::host_side::codec::secret::{decode_resolves_offline, encode_reference};

/// Decodes `D_SUGAR` items with an empty `identity`; `Registry::add` tags each with the verified stamp name.
pub fn decode_sugars(describe: Records<'_>) -> Result<Vec<SugarDecl>, RecErr> {
    Ok(sdk::decode_sugars(describe)?
        .into_iter()
        .map(|s| SugarDecl {
            identity: Arc::from(""),
            role: s.role,
            alias: s.alias,
            word: s.word,
            key: s.key,
            shown: s.shown,
            names: s.names,
        })
        .collect())
}
