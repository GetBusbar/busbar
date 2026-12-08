// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::internal_error;
use busbar_kernel::governance::RecordStoreError;

#[tokio::test]
async fn projects_a_500_internal_error_envelope() {
    let resp = internal_error("test_op", &RecordStoreError::fixed("boom"));
    assert_eq!(
        resp.status(),
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "a store failure must answer 500, not the 200 `Response::default()` would give"
    );
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(
        !body.is_empty(),
        "the body must carry the error envelope, not be empty like `Response::default()`"
    );
    let v = busbar_contract::json::parse_value(&body).expect("valid JSON body");
    assert_eq!(v["error"]["code"], "internal");
}

#[tokio::test]
async fn a_panicked_admin_store_task_logs_busbar_1007_and_answers_500() {
    let (_guard, captured) = crate::test_support::capture_logs();
    let joined = tokio::task::spawn_blocking(|| -> () { panic!("the store task panics") }).await;
    let error = joined.expect_err("a panicking blocking task does not join cleanly");
    let resp = super::join_error("test_op", &error);
    assert_eq!(resp.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let v = busbar_contract::json::parse_value(&body).expect("valid JSON body");
    assert_eq!(v["error"]["code"], "internal");
    let logged = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
    assert_eq!(
        logged.matches("BUSBAR-1007").count(),
        1,
        "exactly one BUSBAR-1007 line: {logged}"
    );
    assert!(logged.contains("ERROR"), "{logged}");
    assert!(logged.contains("test_op"), "{logged}");
}
