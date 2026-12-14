// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin artifact and release-trust decoders (the live copy: busbar-artifact-verifier, which
//! plugin-loader re-exports) on untrusted downloaded bytes: none panics, and an archive that unpacks
//! packages back to one that unpacks to the same manifest.
//!
//! Input: one selector byte, then the bytes for the decoder it picks.

#![forbid(unsafe_code)]
#![no_main]

use busbar_artifact_verifier::release_trust::wire;
use busbar_artifact_verifier::sign::{self, Declares};
use busbar_artifact_verifier::tarball;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&which, body)) = data.split_first() else {
        return;
    };
    match which % 6 {
        0 => {
            if let Ok(plugin) = tarball::unpack(body) {
                if let Ok(again) =
                    tarball::package(&plugin.manifest, &plugin.lib_name, &plugin.lib_bytes)
                {
                    let back = tarball::unpack(&again)
                        .expect("an archive packaged from an unpacked one unpacks");
                    assert_eq!(
                        back.manifest, plugin.manifest,
                        "plugin manifest does not round-trip"
                    );
                }
            }
        }
        1 => {
            let _ = wire::read_keys(body);
        }
        2 => {
            let _ = wire::read_targets(body);
        }
        3 => {
            if let Ok(signature) = std::str::from_utf8(body) {
                let _ = wire::read_seal(signature);
                let _ = wire::sealed_keys_version(signature);
            }
        }
        4 => {
            if let Ok(text) = std::str::from_utf8(body) {
                let _ = sign::parse_release_keys(text);
                let _ = sign::public_key_from_hex(text);
            }
        }
        _ => {
            let _ = Declares::from_declares_json(body);
        }
    }
});
