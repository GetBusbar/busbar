// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 §1 (MR1): the generated document's closed reason tables, moved with the generator
//! from busbar-core-admin (src/v1/json/tests/envelope_reasons.rs). Each declared refusal is rendered
//! through the product's own error envelope and checked against the table the document publishes.

use axum::http::StatusCode;
use axum::response::Response;

use busbar_core_admin::v1::contract::AdminError;
use busbar_core_admin::v1::json::err_json_cond;

async fn parts(resp: Response) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    use http_body_util::BodyExt;
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).expect("body is JSON");
    (status, headers, body)
}

/// The snake-case name of a `Cond` (its `Debug` form), the reason it puts on the wire.
fn snake(debug: &str) -> String {
    let mut out = String::new();
    for (i, c) in debug.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// The 43 conditions of `Cond` at the time MR1 was written, as reasons.
const COND_REASONS: &[&str] = &[
    "stale_if_match",
    "archive_changed",
    "malformed_if_match",
    "unknown_resource",
    "malformed_body",
    "invalid_tree",
    "base_defined",
    "grant_change",
    "bound_keys",
    "still_parent",
    "governance_off",
    "no_signing_key",
    "idempotency_in_flight",
    "at_key_cap",
    "key_revoked",
    "parent_without_group",
    "key_expiry_fields",
    "rebind_target_missing",
    "hook_no_ack",
    "settings_push",
    "malformed_cursor",
    "missing_required_query",
    "invalid_query_value",
    "non_numeric_path",
    "invalid_config",
    "unknown_module",
    "lockout_self",
    "no_disk_base",
    "untrusted_upload",
    "invalid_filename",
    "not_loadable",
    "overlong",
    "no_supervisor",
    "not_restartable",
    "unknown_section",
    "name_collision",
    "invalid_labels",
    "trust_ceiling_raise",
    "operator_file_policy",
    "still_referenced",
    "unpriced",
    "restart_unreachable",
];

/// §1.3: the reasons MR1 adds.
const ADDED_REASONS: &[&str] = &[
    "insufficient_scope",
    "credential_expired",
    "credential_revoked",
    "credential_invalid",
    "if_match_required",
    "cursor_mismatch",
    "cursor_expired",
    "range_too_large",
    "telemetry_disabled",
    "view_unavailable",
    "config_locked",
    "plugin_refused",
    "plugin_rejected",
    // ADMIN-OPS-IDEMPOTENT: a present but malformed `Idempotency-Key` is refused, never ignored.
    "malformed_idempotency_key",
];

/// Reasons for the codes that no `Cond` names (a method refused, a budget spent, a body too large,
/// the replay outcomes, and a conflict or outage with no finer condition). Filed to the
/// coordinator as a design hole in §1.3: every code but `internal` needs a reason.
const CODE_REASONS: &[&str] = &[
    "method_not_allowed",
    "mutation_budget",
    "service_unavailable",
    "request_too_large",
    "state_conflict",
    "idempotency_mismatch",
    "mutation_applied",
    "action_in_flight",
];

/// TRUST-ADMIN-PRODUCER-DESIGN r3 §4.1 and §4.6: the stable trust decision reasons.
const TRUST_REASONS: &[&str] = &[
    "reviewed_digest_required",
    "reviewed_digest_stale",
    "decision_in_progress",
    "outcome_not_applied",
];

/// DES-NATIVE-HOOKS-PARITY r3 B.2(2): the hook writes' candidate refusal.
const CANDIDATE_REASONS: &[&str] = &["config_candidate_refused"];

/// SW-1: `GET /operations/{key}` naming another principal, which no scope reads.
const OWNER_REASONS: &[&str] = &["foreign_principal"];

const PLUGIN_REFUSALS: &[&str] = &[
    "integrity",
    "signature",
    "stamp_missing",
    "stamp_ambiguous",
    "stamp_malformed",
    "kind_unknown",
    "kind_abi",
    "mechanism",
    "layout",
    "semantic",
    "target",
    "engine_range",
    "crypto",
    "manifest_mismatch",
    "door_stamp_mismatch",
    "image_bounds",
    "describe_invalid",
    "cap_unknown",
    "out_of_process_unavailable",
    "local_build",
    "superseded",
    "name_conflict",
];

fn assert_envelope(
    status: StatusCode,
    headers: &axum::http::HeaderMap,
    body: &serde_json::Value,
    what: &str,
) {
    let error = body["error"]
        .as_object()
        .unwrap_or_else(|| panic!("{what}: no error object"));
    let keys: std::collections::BTreeSet<&str> = error.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        std::collections::BTreeSet::from([
            "code",
            "details",
            "message",
            "reason",
            "request_id",
            "retryable"
        ]),
        "{what}: the envelope's keys"
    );
    let request_id = error["request_id"].as_str().unwrap_or_default();
    assert!(
        request_id.starts_with("r_"),
        "{what}: request_id {request_id:?}"
    );
    assert_eq!(
        headers.get("x-request-id").and_then(|v| v.to_str().ok()),
        Some(request_id),
        "{what}: X-Request-Id equals request_id"
    );
    assert!(error["details"].is_object(), "{what}: details is an object");
    assert!(error["retryable"].is_boolean(), "{what}: retryable");
    let _ = status;
}

fn admin_error_of(kind: busbar_core_admin::v1::contract::taxonomy::ErrKind) -> AdminError {
    use busbar_core_admin::v1::contract::taxonomy::ErrKind;
    match kind {
        ErrKind::NotFound => AdminError::not_found("x"),
        ErrKind::Validation => AdminError::Validation("x".into()),
        ErrKind::VersionConflict => AdminError::VersionConflict("x".into()),
        ErrKind::Conflict => AdminError::Conflict("x".into()),
        ErrKind::Forbidden => AdminError::Forbidden {
            needed: busbar_core_admin::v1::contract::Scope::Full,
        },
        ErrKind::UnpricedClass => AdminError::UnpricedClass {
            lane: "l".into(),
            class: None,
        },
    }
}

fn declared_rows() -> Vec<(
    String,
    String,
    busbar_core_admin::v1::contract::taxonomy::DocErr,
)> {
    use busbar_core_admin::v1::contract::taxonomy::{declared_errors, MethodTag};
    let doc = busbar_openapi_gen::openapi_doc();
    let prefix = busbar_core_admin::v1::contract::ADMIN_PREFIX;
    let mut rows = Vec::new();
    for (path, methods) in doc["paths"].as_object().expect("paths") {
        let rel = path.strip_prefix(prefix).unwrap_or(path);
        for (key, _) in methods.as_object().expect("methods") {
            let Some(method) = MethodTag::from_op_key(key) else {
                continue;
            };
            for de in declared_errors(method, rel) {
                rows.push((key.clone(), rel.to_string(), *de));
            }
        }
    }
    assert!(!rows.is_empty(), "no declared_errors rows found");
    rows
}

#[tokio::test]
async fn every_error_has_reason_and_request_id() {
    for (method, rel, de) in declared_rows() {
        let what = format!("{method} {rel} {:?}", de.cond);
        let e = admin_error_of(de.kind);
        let (status, headers, body) = parts(err_json_cond(&e, de.cond)).await;
        assert_envelope(status, &headers, &body, &what);
        assert_eq!(status.as_u16(), de.kind.status(), "{what}");
        assert_eq!(body["error"]["code"], de.kind.code(), "{what}");
        let reason = snake(&format!("{:?}", de.cond));
        assert_eq!(body["error"]["reason"], reason.as_str(), "{what}");
        assert_eq!(
            body["error"]["retryable"],
            reason == "idempotency_in_flight",
            "{what}: retryable is true only for rate_limited, unavailable and idempotency_in_flight"
        );
    }
}

fn reasons_table() -> serde_json::Map<String, serde_json::Value> {
    let doc = busbar_openapi_gen::openapi_doc();
    doc["components"]["x-busbar-reasons"]
        .as_object()
        .expect("components.x-busbar-reasons is generated")
        .clone()
}

#[test]
fn reason_table_is_closed() {
    let table = reasons_table();
    let expected: std::collections::BTreeSet<String> = COND_REASONS
        .iter()
        .chain(ADDED_REASONS)
        .chain(CODE_REASONS)
        .chain(TRUST_REASONS)
        .chain(CANDIDATE_REASONS)
        .chain(OWNER_REASONS)
        .map(|s| s.to_string())
        .collect();
    let have: std::collections::BTreeSet<String> = table.keys().cloned().collect();
    assert_eq!(have, expected, "the table is the Cond set plus section 1.3");
    for (reason, row) in &table {
        let row = row.as_object().expect("row");
        for key in ["code", "http", "retryable", "details_schema"] {
            assert!(row.contains_key(key), "{reason}: no {key}");
        }
    }
    for (method, rel, de) in declared_rows() {
        let reason = snake(&format!("{:?}", de.cond));
        let row = &table[&reason];
        let primary = row["code"] == de.kind.code() && row["http"] == de.kind.status();
        let also = row["also"].as_array().is_some_and(|a| {
            a.iter()
                .any(|r| r["code"] == de.kind.code() && r["http"] == de.kind.status())
        });
        assert!(
            primary || also,
            "{method} {rel}: {reason} is declared as {} {} but the table says {row}",
            de.kind.code(),
            de.kind.status()
        );
    }
}

#[test]
fn plugin_refusal_map_total() {
    let doc = busbar_openapi_gen::openapi_doc();
    let list: Vec<&str> = doc["components"]["x-busbar-plugin-refusals"]
        .as_array()
        .expect("components.x-busbar-plugin-refusals is generated")
        .iter()
        .map(|v| v.as_str().expect("a name"))
        .collect();
    assert_eq!(
        list, PLUGIN_REFUSALS,
        "exactly the 22 MIN-3 RefusalCode names"
    );
    let table = reasons_table();
    assert_eq!(table["plugin_refused"]["code"], "conflict");
    assert_eq!(table["plugin_refused"]["http"], 409);
}

#[test]
fn if_match_required_is_precondition_required_428() {
    let table = reasons_table();
    assert_eq!(table["if_match_required"]["code"], "precondition_required");
    assert_eq!(table["if_match_required"]["http"], 428);
    assert_eq!(table["if_match_required"]["retryable"], false);
}

/// `components.x-busbar-unit-reasons` (ADMIN-API-1.6 §3.4) COVERS EVERY FAILURE: each refusal
/// and failure `ReasonCode` has one row with its `class` (`client`, `policy`, `upstream` or
/// `engine`, the record's own) and its `steps`, plus `timed_out`, which a record names without one.
#[test]
fn unit_reasons_cover_failures() {
    use busbar_contract::caps::ReasonCode;
    let doc = busbar_openapi_gen::openapi_doc();
    let table = doc["components"]["x-busbar-unit-reasons"]
        .as_object()
        .expect("components.x-busbar-unit-reasons is generated");
    for reason in ReasonCode::ALL {
        let row = table
            .get(reason.as_str())
            .unwrap_or_else(|| panic!("{} has no unit-reason row", reason.as_str()));
        let class = row["class"].as_str().expect("a class");
        assert!(
            ["client", "policy", "upstream", "engine"].contains(&class),
            "{}: {class}",
            reason.as_str()
        );
        assert_eq!(
            class,
            busbar_core_admin::v1::records::unit_reason_class(*reason)
        );
        assert!(!row["steps"].as_array().expect("steps").is_empty());
    }
    for extra in ["superseded", "timed_out"] {
        assert!(table.contains_key(extra), "{extra} has no unit-reason row");
    }
    assert_eq!(
        table.len(),
        ReasonCode::ALL.len() + 1,
        "only timed_out beside them"
    );
}

/// C5: the reason table is closed over what a handler raises. `read_budget` (no admin read budget
/// exists), `currency_change` (cost is unitless, #66; a body naming `currency` is a 400), and
/// `instance_not_configured` and `restart_required` (no handler names either) were published in the
/// table, the generated document and the committed `openapi.json`, yet nothing raised them. So was
/// `recovery_conflict`, after the switch removed the ledger recovery routes and their `Cond`.
#[test]
fn no_reason_is_published_that_nothing_raises() {
    const NEVER_RAISED: [&str; 5] = [
        "read_budget",
        "currency_change",
        "instance_not_configured",
        "restart_required",
        "recovery_conflict",
    ];
    let table = reasons_table();
    let committed: serde_json::Value = serde_json::from_slice(
        &std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../dist/default/openapi.json"
        ))
        .expect("read the committed openapi.json"),
    )
    .expect("the committed document parses");
    let published = committed["components"]["x-busbar-reasons"]
        .as_object()
        .expect("the committed document carries x-busbar-reasons");
    for reason in NEVER_RAISED {
        assert!(
            busbar_kernel::admin::reasons::row(reason).is_none(),
            "{reason}: in the kernel reason table, but no handler raises it"
        );
        assert!(
            !table.contains_key(reason),
            "{reason}: in the generated x-busbar-reasons, but no handler raises it"
        );
        assert!(
            !published.contains_key(reason),
            "{reason}: in the committed openapi.json, but no handler raises it"
        );
    }
}
