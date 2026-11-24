// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 section 7.2: the `/audit` query surface.

use std::collections::HashMap;

use axum::body::to_bytes;
use axum::extract::Query;
use busbar_kernel::audit::auditlog::PlaneAuditLog;
use busbar_kernel::audit_ring::AuditEntry;

use super::handlers::{get_audit, get_audit_on};

fn q(pairs: &[(&str, &str)]) -> Query<HashMap<String, String>> {
    Query(
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect(),
    )
}

#[tokio::test]
async fn audit_has_no_kinds_param() {
    let response = get_audit(q(&[("kinds", "hook")])).await;
    assert_eq!(response.status().as_u16(), 400, "`kinds=` does not exist");
}

#[tokio::test]
async fn audit_severity_is_a_closed_set() {
    assert_eq!(
        get_audit(q(&[("severity", "loud")]))
            .await
            .status()
            .as_u16(),
        400
    );
    for ok in ["info", "warning", "error"] {
        let log = PlaneAuditLog::from_test_entries([]);
        let response = get_audit_on(q(&[("severity", ok)]).0, &log).await;
        assert_eq!(response.status().as_u16(), 200, "{ok}");
    }
}

#[tokio::test]
async fn audit_feed_combines_filters_before_selecting_rows() {
    let cases = [
        (
            "hook.register",
            "hook:target",
            "warning",
            "hook",
            "primary",
            "node-a",
        ),
        (
            "hook.replace",
            "hook:target",
            "warning",
            "hook",
            "primary",
            "node-a",
        ),
        (
            "group.create",
            "hook:target",
            "warning",
            "hook",
            "primary",
            "node-a",
        ),
        (
            "hook.register",
            "hook:other",
            "warning",
            "hook",
            "primary",
            "node-a",
        ),
        (
            "hook.register",
            "hook:target",
            "info",
            "hook",
            "primary",
            "node-a",
        ),
        (
            "hook.register",
            "hook:target",
            "warning",
            "plane",
            "primary",
            "node-a",
        ),
        (
            "hook.register",
            "hook:target",
            "warning",
            "hook",
            "secondary",
            "node-a",
        ),
        (
            "hook.register",
            "hook:target",
            "warning",
            "hook",
            "primary",
            "node-b",
        ),
    ];
    let log = PlaneAuditLog::from_test_entries(cases.into_iter().enumerate().map(
        |(i, (action, resource, severity, kind, instance, chain))| {
            let seq = i as u64 + 1;
            AuditEntry {
                seq,
                ts: seq,
                action: action.into(),
                resource: resource.into(),
                severity: severity.into(),
                kind: Some(kind.into()),
                instance: Some(instance.into()),
                chain: chain.into(),
                hash: seq.to_string(),
                ..AuditEntry::default()
            }
        },
    ));

    for (action, expected) in [
        ("hook", vec!["hook.register", "hook.replace"]),
        ("hook.register", vec!["hook.register"]),
        ("hook.delete", vec![]),
    ] {
        let response = get_audit_on(
            q(&[
                ("action", action),
                ("resource", "hook:target"),
                ("severity", "warning"),
                ("kind", "hook"),
                ("instance", "primary"),
                ("chain", "node-a"),
                ("order", "asc"),
            ])
            .0,
            &log,
        )
        .await;
        assert_eq!(response.status().as_u16(), 200);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};
        let page = busbar_contract::json::parse_value(&body).unwrap();
        let actions: Vec<_> = page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["action"].as_str().unwrap())
            .collect();
        assert_eq!(actions, expected, "action filter {action}");
        assert!(page["next_cursor"].is_str());
    }
}

#[cfg(feature = "openapi-schema")]
#[test]
fn audit_action_catalogue_closed() {
    let doc = crate::v1::json::handlers::openapi_doc();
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
