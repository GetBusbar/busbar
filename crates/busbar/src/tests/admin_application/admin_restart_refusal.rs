// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::{self, JsonValueTrait as _};
use busbar_kernel::audit_ring;

#[tokio::test]
async fn test_admin_v1_restart_refuses_when_it_cannot_restart() {
    if std::env::var_os("BUSBAR_ADMIN_RESTART_UNSUPERVISED_PROCESS").is_none() {
        let current = std::thread::current();
        let mut child =
            tokio::process::Command::new(std::env::current_exe().expect("test executable"));
        child
            .args(["--exact", current.name().expect("test name"), "--nocapture"])
            .env("BUSBAR_ADMIN_RESTART_UNSUPERVISED_PROCESS", "1")
            .env_remove("INVOCATION_ID")
            .env_remove("KUBERNETES_SERVICE_HOST")
            .kill_on_drop(true);
        let output = tokio::time::timeout(std::time::Duration::from_secs(90), child.output())
            .await
            .expect("the unsupervised restart assertions timed out")
            .expect("run the restart assertions in an unsupervised process");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success()
                && (stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;")
                    || busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&stdout)),
            "unsupervised restart assertions failed: {}\n{stdout}\n{stderr}",
            output.status
        );
        return;
    }
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));

    let baseline_seq = busbar_kernel::audit::auditlog::AUDIT_LOG
        .list_filtered(0, 1, None, None)
        .first()
        .map(|e| e.seq)
        .unwrap_or(0);
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_restart_refuses_when_it_cannot_restart-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        ),
    )
    .await;
    let served = prepared.serve(app).await;
    let (addr, _h, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let admin = |req: reqwest::RequestBuilder| req.header("authorization", "Bearer admintok");
    let url = format!("http://{addr}/api/v1/admin/restart");

    let resp = admin(client.post(&url))
        .header("content-type", "application/json")
        .body(r#"{"confrim": true}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        400,
        "unknown field must not restart"
    );

    let resp = admin(client.post(&url)).send().await.unwrap();
    assert_eq!(
        resp.status().as_u16(),
        409,
        "an unsupervised restart must be refused unless confirmed"
    );
    let body = json::parse_value(&resp.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], "conflict");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("confirm"),
        "the refusal must tell the operator how to proceed: {body}"
    );

    let resp = admin(client.post(&url))
        .header("content-type", "application/json")
        .body(r#"{"confirm": true}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        409,
        "a process with no shutdown channel cannot restart itself"
    );
    let body = json::parse_value(&resp.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], "conflict");
    let msg = body["error"]["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("cannot restart itself"),
        "with `confirm: true` the supervisor gate must be PASSED and the refusal must come from \
         the no-shutdown-channel gate, not the supervisor gate: {body}"
    );
    assert!(
        !msg.contains("confirm"),
        "a confirmed request must never be refused for lack of confirmation: {body}"
    );

    let entries = busbar_kernel::audit::auditlog::AUDIT_LOG.list_filtered(
        0,
        audit_ring::MAX_AUDIT_ENTRIES,
        None,
        None,
    );
    let restarts: Vec<_> = entries
        .iter()
        .filter(|e| e.action == "admin.restart" && e.seq > baseline_seq)
        .collect();
    assert!(
        restarts.len() >= 2,
        "each refusal must be audited, got {restarts:?}"
    );
    assert!(
        restarts
            .iter()
            .all(|e| e.outcome == audit_ring::OUTCOME_REJECTED),
        "a refused restart must never be recorded as applied: {restarts:?}"
    );
}
