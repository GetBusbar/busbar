// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DECLARED WORDS SURFACE (GENERIC-MEMBERS section 5.4): every component and field of the admin document that
//! spells the llm plane's words today is still there, under the same name, once those words come from the plane's
//! declaration instead of a core literal.
//!
//! GREEN TODAY AND MUST STAY GREEN: it guards the admin batch, which generates these names from the declaring
//! plane's nouns. This crate's tests cannot seat the default image's planes, so the assertion reads the committed
//! `openapi.json` (the document `api_revision.rs` pins and the drift tests hold the served one to). The hook attach
//! targets `pools` / `pools.<pool>` and the `POST /adjust` body key are runtime surfaces, proven on the real binary
//! by `dist/default`'s tests, not here.

use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _, Value};

/// The committed document: the default distribution owns it (`dist/default/openapi.json`).
const COMMITTED_OPENAPI: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../dist/default/openapi.json"
);

/// The configuration components the admin document describes the llm plane's block with.
const CONFIG_COMPONENTS: &[&str] = &[
    "Model",
    "Pool",
    "PoolAffinity",
    "PoolBreaker",
    "PoolBreakerTrip",
    "PoolDocument",
    "PoolDocumentMember",
    "PoolDocumentRichMember",
    "PoolFailover",
    "PoolMember",
    "PoolOnExhausted",
    "PoolRichMember",
    "Pools",
];

/// `(component, field)`: the API fields that spell the member-set noun.
const FIELDS: &[(&str, &str)] = &[
    ("CreateKeyReq", "allowed_pools"),
    ("CreatedKeyView", "allowed_pools"),
    ("KeyView", "allowed_pools"),
    ("RotatedKeyView", "allowed_pools"),
    ("UpdateKeyReq", "allowed_pools"),
    ("BillingPartition", "selected_set"),
    ("UnitBilling", "request_set"),
    ("LimitView", "member_set"),
];

fn committed() -> Value {
    let bytes = std::fs::read(COMMITTED_OPENAPI).expect("read the committed openapi.json");
    busbar_contract::json::parse_value(&bytes).expect("the committed document parses")
}

#[test]
fn declared_words_surface() {
    let doc = committed();
    let mut missing = Vec::new();

    let defs = &doc["x-busbar-config-schemas"]["schema"]["$defs"];
    for name in CONFIG_COMPONENTS {
        if !defs[*name].is_object() {
            missing.push(format!("config component {name}"));
        }
    }

    let schemas = &doc["components"]["schemas"];
    for (component, field) in FIELDS {
        if !schemas[*component]["properties"][*field].is_object() {
            missing.push(format!("{component}.{field}"));
        }
    }

    // The group-limit `pool` key: a windowed limit names the member set it is scoped to.
    for limit in ["ConfigInputLimit", "Limit"] {
        let variants = if limit == "Limit" {
            &defs[limit]["oneOf"]
        } else {
            &schemas[limit]["oneOf"]
        };
        let scoped = variants.as_array().is_some_and(|variants| {
            variants
                .iter()
                .any(|v| v["properties"]["pool"].is_object() && v["properties"]["per"].is_object())
        });
        if !scoped {
            missing.push(format!("{limit}: a windowed limit's `pool` key"));
        }
    }

    assert!(
        missing.is_empty(),
        "the admin document no longer serves these declared words:\n{}",
        missing.join("\n")
    );
}
