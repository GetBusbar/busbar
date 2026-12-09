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

/// Every line logged on this thread while it is the default subscriber, as the fmt layer prints
/// them.
#[derive(Clone, Default)]
struct Logged(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Logged {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `f`'s answer and every line it logged.
fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
    let lines = Logged::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let answer = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        f()
    });
    let text = String::from_utf8_lossy(&lines.0.lock().unwrap()).into_owned();
    (answer, text)
}

/// A generic 500 whose error envelope says `internal` and nothing of the store.
async fn assert_generic_internal(resp: axum::response::Response) {
    assert_eq!(resp.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let v = busbar_contract::json::parse_value(&body).expect("valid JSON body");
    assert_eq!(v["error"]["code"], "internal");
    let text = String::from_utf8_lossy(&body);
    assert!(!text.contains("boom"), "{text}");
}

/// BUSBAR-1006: a key store operation that fails is logged with the code and the operation, and
/// answered as a generic 500 `internal` (the store's detail stays in the log).
#[tokio::test]
async fn err_busbar_1006_a_failed_key_store_operation_logs_the_code() {
    let (resp, text) = logged(|| internal_error("update_key", &RecordStoreError::fixed("boom")));
    let banner = busbar_kernel::diagnostics::ADMIN_STORE_OPERATION_FAILED
        .banner()
        .to_string();
    let line = text
        .lines()
        .find(|line| line.contains(&banner))
        .unwrap_or_else(|| panic!("the store failure carries {banner}: {text}"));
    assert!(line.contains("operation=\"update_key\""), "{line}");
    assert!(line.contains("boom"), "{line}");
    assert_generic_internal(resp).await;
}

/// BUSBAR-1007: a key store task that does not join (cancelled or panicked) is logged with the
/// code and the operation, and answered as a generic 500 `internal`.
#[tokio::test]
async fn err_busbar_1007_an_unjoined_key_store_task_logs_the_code() {
    let task = tokio::spawn(std::future::pending::<()>());
    task.abort();
    let joined = task.await.expect_err("an aborted task does not join");
    let (resp, text) = logged(|| super::join_error("create_key", &joined));
    let banner = busbar_kernel::diagnostics::ADMIN_STORE_TASK_JOIN_FAILED
        .banner()
        .to_string();
    let line = text
        .lines()
        .find(|line| line.contains(&banner))
        .unwrap_or_else(|| panic!("the join failure carries {banner}: {text}"));
    assert!(line.contains("operation=\"create_key\""), "{line}");
    assert!(line.contains("admin store task failed to join"), "{line}");
    assert_generic_internal(resp).await;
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
