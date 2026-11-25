// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ARCH-E14 red-first (D4): the generated `/usage` schema reports counts per declared class, with
//! no token fields of its own. Moved with the generator from busbar-core-admin
//! (src/v1/tests/kinds_lists_root_terms.rs).

/// `/usage` counts ride in `classes` (the plane's declared units) and rows name a `member`; core
/// serves no token field and no model dimension (D3, D4b; owner, 19 Nov: nothing is locked before
/// 1.6.0 ships).
#[test]
fn kinds_lists_root_terms_usage_has_no_token_fields() {
    let doc = busbar_openapi_gen::openapi_doc();
    let schemas = &doc["components"]["schemas"];
    let breakdown = &schemas["UsageBreakdown"]["properties"];
    assert!(
        breakdown.get("classes").is_some(),
        "usage reports declared classes"
    );
    for field in [
        "tokens_input",
        "tokens_output",
        "tokens_cache_read",
        "tokens_cache_creation",
    ] {
        assert!(
            breakdown.get(field).is_none(),
            "usage still serves the core token field `{field}`"
        );
    }
    assert!(
        schemas.get("ModelUsageView").is_none(),
        "usage still serves a per-model row"
    );
}
