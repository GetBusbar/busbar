// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin wire decoders on bytes a plugin hands the host: the record walker (every record,
//! its text and pair shapes and its nested records) and the plane's typed decoder (resource
//! admission). None of them may panic on any input.

#![forbid(unsafe_code)]
#![no_main]

use busbar_plugin_sdk::records::{Rec, Records};
use busbar_plugin_sdk::resource_admission;
use libfuzzer_sys::fuzz_target;

/// Every record the walker yields, read under every shape the host reads records with.
fn walk(records: Records<'_>) {
    for rec in records {
        let Ok(rec) = rec else { return };
        read(rec);
        walk(rec.nested());
    }
}

fn read(rec: Rec<'_>) {
    let _text = rec.text();
    let _pair = rec.pair();
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, body)) = data.split_first() else {
        return;
    };
    match which % 4 {
        0 => {
            let _selection = resource_admission::decode_selection(body);
        }
        1 => {
            let _echo = resource_admission::decode_echo(body);
        }
        // The caller's byte limit is its own output cap; the input's length lets the decoder
        // past that check so its parse is what is fuzzed.
        2 => {
            let _inventory = resource_admission::decode_inventory(body, body.len());
        }
        _ => walk(Records::new(body)),
    }
});
