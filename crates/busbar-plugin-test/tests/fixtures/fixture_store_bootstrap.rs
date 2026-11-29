// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Frame construction and exact bootstrap-prefix recovery shared by fixture images and tests.

use busbar_plugin_sdk::fail::{failed, refused, Fail};

/// The header frame's magic.
pub(super) const MAGIC: &[u8; 16] = b"busbar.fixture.1";

pub(super) fn limit() -> Fail {
    Fail::failed(failed::F_LIMIT)
}

/// `body` framed.
pub(super) fn framed(body: &[u8]) -> Result<Vec<u8>, Fail> {
    let len = u32::try_from(body.len()).map_err(|_| limit())?;
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// The exact bootstrap frame this writer can place. Recover an incomplete bootstrap only when
/// every existing byte agrees with it. A previous writer's partially written random identities may
/// differ; preserve that file for explicit recovery rather than guessing its intended header.
pub(super) fn bootstrap(bytes: &[u8], fresh: [[u8; 16]; 3]) -> Result<Vec<u8>, Fail> {
    let mut header = Vec::with_capacity(MAGIC.len() + 48);
    header.extend_from_slice(MAGIC);
    for id in &fresh {
        header.extend_from_slice(id);
    }
    let header = framed(&header)?;
    if !header.starts_with(bytes) {
        return Err(Fail::refused_because(
            refused::R_CONFIG,
            "the settings path holds an incomplete or unrelated fixture store header; preserve it and recover explicitly",
        ));
    }
    Ok(header)
}

#[cfg(test)]
mod bootstrap_tests {
    use super::*;

    #[test]
    fn only_exact_bootstrap_prefixes_can_be_replaced() {
        let identities = [[1; 16], [2; 16], [3; 16]];
        let header = bootstrap(&[], identities).expect("new file");
        for end in 0..header.len() {
            assert_eq!(bootstrap(&header[..end], identities).unwrap(), header);
        }
        for unrelated in [
            b"operator-owned config".as_slice(),
            b"x",
            &[255, 255, 255, 255],
        ] {
            assert!(bootstrap(unrelated, identities).is_err());
        }
        // Valid-looking framing and magic do not authorize guessing another writer's IDs.
        let mut other = header[..21].to_vec();
        other[20] = 9;
        assert!(bootstrap(&other, identities).is_err());
    }
}
