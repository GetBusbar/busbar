// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 section 7.2: the `/audit` query surface.

use std::collections::HashMap;

use axum::body::to_bytes;
use axum::extract::Query;
use busbar_kernel::audit::auditlog::PlaneAuditLog;
use busbar_kernel::audit_ring::AuditEntry;

use super::handlers::{get_audit, get_audit_on, get_audit_on_with};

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
    let response = get_audit(axum::http::HeaderMap::new(), q(&[("kinds", "hook")])).await;
    assert_eq!(response.status().as_u16(), 400, "`kinds=` does not exist");
}

#[tokio::test]
async fn audit_severity_is_a_closed_set() {
    assert_eq!(
        get_audit(axum::http::HeaderMap::new(), q(&[("severity", "loud")]))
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
        use busbar_contract::json::JsonValueTrait as _;
        let page = busbar_contract::json::parse_value(&body).unwrap();
        let actions: Vec<_> = page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["action"].as_str().unwrap())
            .collect();
        assert_eq!(actions, expected, "action filter {action}");
        assert!(page["next_cursor"].is_string());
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

/// One row per chain on `chains` chains, at increasing instants.
fn many_chains(chains: u64) -> PlaneAuditLog {
    PlaneAuditLog::from_test_entries((1..=chains).map(|i| AuditEntry {
        seq: 1,
        ts: i,
        at_ms: Some(i * 1000),
        action: "hook.register".into(),
        resource: "hook:x".into(),
        chain: format!("node_{i:016x}"),
        hash: format!("{i:064x}"),
        ..AuditEntry::default()
    }))
}

async fn page_of(response: axum::response::Response) -> (u16, serde_json::Value) {
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

/// M6-audit-late-fork ruling (c): the audit cursor is opaque binary in base64url, encoded once
/// (never hex over base64).
#[tokio::test]
async fn an_ascending_audit_cursor_is_base64url_once() {
    let log = many_chains(2);
    let (status, page) =
        page_of(get_audit_on(q(&[("order", "asc"), ("limit", "1")]).0, &log).await).await;
    assert_eq!(status, 200);
    let cursor = page["next_cursor"].as_str().unwrap();
    let key = cursor
        .strip_prefix("k2.audit.")
        .and_then(|rest| rest.rsplit_once('.'))
        .map(|(_, key)| key)
        .unwrap_or_else(|| panic!("not a k2 audit cursor: {cursor}"));
    assert!(
        key.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "{cursor}"
    );
    assert!(!cursor.contains(&hex::encode("v4:")), "hex twice: {cursor}");
}

/// Ruling (c): a cursor longer than 2 KB is never taken in a URL.
#[tokio::test]
async fn a_cursor_past_2_kb_is_refused_in_the_url() {
    let log = many_chains(60);
    let (status, page) =
        page_of(get_audit_on(q(&[("order", "asc"), ("limit", "1000")]).0, &log).await).await;
    assert_eq!(status, 200);
    let cursor = page["next_cursor"].as_str().unwrap().to_owned();
    assert!(
        cursor.len() > 2048,
        "60 chains make a long cursor: {}",
        cursor.len()
    );
    let (status, refused) =
        page_of(get_audit_on(q(&[("order", "asc"), ("cursor", &cursor)]).0, &log).await).await;
    assert_eq!(status, 400, "{refused}");
}

/// Ruling (c): a cursor past 2 KB is taken in the `X-Busbar-Cursor` header (never in the URL, never
/// in both), and an edited one is refused 400, never interpreted.
#[tokio::test]
async fn a_long_cursor_is_taken_in_the_header_and_an_edited_one_is_refused() {
    let log = many_chains(60);
    let asc = || q(&[("order", "asc"), ("limit", "1000")]).0;
    let (_, page) = page_of(get_audit_on(asc(), &log).await).await;
    let cursor = page["next_cursor"].as_str().unwrap().to_owned();
    assert!(cursor.len() > 2048);
    let (status, next) = page_of(get_audit_on_with(asc(), Some(&cursor), &log).await).await;
    assert_eq!(status, 200, "{next}");
    assert_eq!(next["items"].as_array().unwrap().len(), 0, "{next}");
    assert!(next["next_cursor"].is_string());

    let mut both = asc();
    both.insert("cursor".into(), cursor.clone());
    let (status, _) = page_of(get_audit_on_with(both, Some(&cursor), &log).await).await;
    assert_eq!(status, 400, "the query or the header, never both");

    let mut edited = cursor.clone().into_bytes();
    let at = edited.len() - 10;
    edited[at] = if edited[at] == b'A' { b'B' } else { b'A' };
    let edited = String::from_utf8(edited).unwrap();
    let (status, refused) = page_of(get_audit_on_with(asc(), Some(&edited), &log).await).await;
    assert_eq!(status, 400, "an edited cursor is refused: {refused}");

    // Bound to its read: the same cursor under other filters is refused.
    let mut other = asc();
    other.insert("action".into(), "hook".into());
    let (status, _) = page_of(get_audit_on_with(other, Some(&cursor), &log).await).await;
    assert_eq!(status, 400, "a cursor of another read is refused");
}
