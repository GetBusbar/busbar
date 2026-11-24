// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 section 7.2: the generated document publishes the kernel's closed audit action
//! catalogue and the `/audit` query surface. Moved with the generator from busbar-core-admin
//! (src/v1/json/tests/audit_feed_tests.rs).

#[test]
fn audit_action_catalogue_closed() {
    let doc = busbar_openapi_gen::openapi_doc();
    let table = doc["components"]["x-busbar-audit-actions"]
        .as_object()
        .expect("components.x-busbar-audit-actions is generated");
    let published: Vec<&str> = table.keys().map(String::as_str).collect();
    let mut kernel = busbar_kernel::audit::auditlog::AUDIT_ACTIONS.to_vec();
    kernel.sort();
    let mut published_sorted = published.clone();
    published_sorted.sort();
    assert_eq!(
        published_sorted, kernel,
        "the document publishes the kernel catalogue"
    );
    assert!(!published.contains(&"keyset.rotated"));
    let audit = &doc["paths"]["/api/v1/admin/audit"]["get"];
    let params = audit["parameters"]
        .as_array()
        .expect("audit query parameters");
    let mut names: Vec<_> = params
        .iter()
        .map(|p| {
            assert_eq!(p["in"], "query");
            p["name"].as_str().expect("a named query parameter")
        })
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "action", "chain", "cursor", "instance", "kind", "limit", "order", "resource",
            "severity", "wait"
        ]
    );
    assert!(audit["responses"]["503"].is_object());
}
