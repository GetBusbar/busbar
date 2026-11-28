// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Secret request encoders and describe decoders (IF §8.8). W1-A6. The bytes are read and written by the sdk
//! (`busbar_plugin_sdk::host_side::codec::secret`); this file maps what it read onto core's `SugarDecl`.

use std::sync::Arc;

use busbar_plugin_sdk::host_side::codec::secret as sdk;
use busbar_plugin_sdk::records::{RecErr, Records};

use crate::secret::SugarDecl;

pub use busbar_plugin_sdk::host_side::codec::secret::{decode_resolves_offline, encode_reference};

/// Round 6: every D_SUGAR item of one describe answer (validated by the sdk reader).
///
/// The declaring plugin's identity is not in the describe bytes, so each `SugarDecl` carries an empty one; the
/// registry (`Registry::add`) tags it with the verified stamp name.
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

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::records::{tag as generic, Reply, Writer as _};
    use busbar_plugin_sdk::secret::tag;

    #[test]
    fn a_sugar_item_becomes_a_declaration_with_an_empty_identity() {
        let mut tail = Reply::new();
        for t in ["file", "path", "", "the file"] {
            tail.put_text(generic::TEXT, t).unwrap();
        }
        let mut body = vec![0u8; 8];
        body.extend_from_slice(tail.as_bytes());
        let mut r = Reply::new();
        r.put(tag::D_SUGAR, &body).unwrap();
        let s = decode_sugars(Records::new(r.as_bytes())).unwrap();
        assert_eq!(s.len(), 1);
        assert_eq!(&*s[0].identity, "");
        assert_eq!(&*s[0].word, "file");
        assert_eq!(&*s[0].names, "the file");
    }
}
