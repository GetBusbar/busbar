// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! busbar-json against serde_json: a document within busbar's depth bound that serde_json reads
//! (exact numbers, as the root workspace configures it) busbar reads too, and the reverse.

#![forbid(unsafe_code)]
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let ours = busbar_plugin_sdk::json::parse_value(data).is_ok();
    if busbar_plugin_sdk::json::exceeds_max_depth(data, busbar_plugin_sdk::json::MAX_JSON_DEPTH) {
        assert!(
            !ours,
            "busbar-json read a document deeper than MAX_JSON_DEPTH"
        );
        return;
    }
    let oracle = serde_json::from_slice::<serde_json::Value>(data).is_ok();
    assert_eq!(
        ours, oracle,
        "busbar-json and serde_json disagree on acceptance"
    );
});
