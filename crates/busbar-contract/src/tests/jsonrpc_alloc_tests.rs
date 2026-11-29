// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The JSON-RPC reader's allocation bound, kept here because it reads this crate's allocation probe
//! (`alloc_counter`); the reader itself is the sdk's (`busbar_plugin_sdk::jsonrpc`, re-exported as `jsonrpc`).

use crate::json;
use crate::jsonrpc::{read_response, Reply};

#[test]
fn oversized_fallback_does_not_allocate_the_full_rendered_string() {
    use crate::alloc_counter::{AllocationLifetimeObservations, AllocationLifetimeProbe};

    let text = "x".repeat(65_537);
    let body = json::json!({"jsonrpc":"2.0","id":1,"error":text.as_str()});
    let id = json::json!(1);
    // The old Value::to_string() copied the complete serialized string, including both quotes.
    let probe = AllocationLifetimeProbe::start_exact_size(text.len() + 2);
    let reply = read_response(&body, &id).unwrap();
    assert_eq!(probe.finish(), AllocationLifetimeObservations::default());
    assert_eq!(
        reply,
        Reply::Error {
            code: None,
            message: format!("\"{}", &text[..511])
        }
    );
}
