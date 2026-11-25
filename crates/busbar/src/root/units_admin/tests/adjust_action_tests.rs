// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::json;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Bind a plane declaring the scope kind `pool` (the llm plane's, as its image declares it; test code
/// may spell it), so the correction's `pool` key is a declared scope kind. Not the fallback plane:
/// nothing but the kind is read.
pub(super) fn bind_pool_kind() {
    busbar_kernel::test_hooks::member_sets::bind(&[
        busbar_kernel::test_hooks::member_sets::Described {
            key: "adjust-pool-kind",
            fallback: false,
            root_term: "pools",
            words: busbar_contract::member_set::MemberSetWords {
                set: "pool",
                sets: "pools",
                member: "model",
                members: "models",
            },
            scope_kinds: &["pool"],
            member_paths: &["/models/*"],
            member_set_paths: &["/*"],
        },
    ]);
}

fn request(action: &str) -> super::super::super::AdminRequest {
    super::super::super::AdminRequest::test_fixture(crate::root::units_admin::TestAdminRequest { method: "POST".into(), path: "/api/v1/admin/adjust".into(), credential: None,
        headers: vec![("idempotency-key".into(), action.into())],
        body: json::to_vec(&json::json!({
            "key": "key", "lane": "lane", "entry": busbar_kernel::cost::EntryKey::new(300, [7; 8], 1).hex(),
            "rate_card_epoch_ms": 350, "pool": "pool", "delta": {"input": "-0.000001"},
            "reason": "private operator explanation"
        })).unwrap(), at: busbar_kernel::store::now(), unit: 1,
    })
}

#[tokio::test]
async fn adjustment_lost_response_replays_durable_action_without_second_delta() {
    bind_pool_kind();
    let store = crate::root::real_store::admin_scoped().await;
    let replay_store: super::super::super::bound::ReplayStore = {
        let store = store.clone();
        Arc::new(move || Some(store.clone()))
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let adjuster: UsageAdjuster = {
        let calls = calls.clone();
        Arc::new(move |correction| {
            let calls = calls.clone();
            Box::pin(async move {
                assert_eq!(
                    correction.delta["input"],
                    busbar_contract::Count::from_micros(-1)
                );
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(Ok(()))
            })
        })
    };
    let mut unit = request("lost-response");
    let ask = async |unit: &super::super::super::AdminRequest, actor: &str| {
        adjust_request(
            unit,
            unit.body(),
            busbar_contract::authz::Scope::Full,
            actor,
            Some(&replay_store),
            &|_| true,
            &adjuster,
        )
        .await
        .unwrap()
    };
    let discarded = ask(&unit, "actor-a").await;
    assert_eq!(discarded.status, 200);
    unit.edit_for_test(|draft| draft.at += 86_400);
    let replay = ask(&unit, "actor-a").await;
    assert_eq!(replay.body, discarded.body);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let receipt: json::Value = json::parse_value(&replay.body).unwrap();
    assert_eq!(receipt["effect"], "applied");
    assert_eq!(receipt["actor"], "actor-a");
    assert_eq!(receipt["target"], "key");
    assert_eq!(
        receipt["reason_hash"],
        busbar_contract::redacted::sha256_hex(b"private operator explanation")
    );
    assert!(!String::from_utf8(replay.body)
        .unwrap()
        .contains("private operator explanation"));
    let original = unit.body().to_vec();
    unit.edit_for_test(|draft| draft.body = b"{".to_vec());
    assert_eq!(ask(&unit, "actor-a").await.status, 409);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    unit.edit_for_test(|draft| draft.body = original);
    unit.edit_for_test(|draft| draft.headers[0].1 = "intentional-second-action".into());
    assert_eq!(ask(&unit, "actor-a").await.status, 200);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(ask(&unit, "actor-b").await.status, 200);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn adjustment_unknown_effect_remains_in_custody_without_reapplying() {
    bind_pool_kind();
    let store = crate::root::real_store::admin_scoped().await;
    let replay_store: super::super::super::bound::ReplayStore =
        Arc::new(move || Some(store.clone()));
    let calls = Arc::new(AtomicUsize::new(0));
    let adjuster: UsageAdjuster = {
        let calls = calls.clone();
        Arc::new(move |_| {
            let calls = calls.clone();
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Err("effect landed but acknowledgement failed".into())
            })
        })
    };
    let mut unit = request("unknown-effect");
    unit.edit_for_test(|draft| {
        draft
            .headers
            .push(("x-busbar-adjust-effect".into(), "applied".into()))
    });
    for _ in 0..2 {
        let answer = adjust_request(
            &unit,
            unit.body(),
            busbar_contract::authz::Scope::Full,
            "actor",
            Some(&replay_store),
            &|_| true,
            &adjuster,
        )
        .await
        .unwrap();
        assert_eq!(answer.status, 409);
        assert_eq!(
            super::super::super::adjustment_audit_outcome(Some(&answer), false),
            busbar_kernel::audit_ring::OUTCOME_DEGRADED
        );
        let doc: json::Value = json::parse_value(&answer.body).unwrap();
        assert_eq!(doc["effect"], "unknown");
        // The ledger recovery route is deleted (SWITCH D1): an unknown effect is reconciled by
        // reading the target's usage, never by a route that no longer exists.
        assert_eq!(doc["recovery"], "read_usage");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn exact_adjustment_rejects_excess_precision_and_blank_reason_before_effect() {
    bind_pool_kind();
    let unit = request("precision");
    let mut body: json::Value = json::parse_value(unit.body()).unwrap();
    body["delta"]["input"] = json::json!("0.0000001");
    assert!(parse_correction(&json::to_vec(&body).unwrap(), &|_| true, true).is_err());
    body["delta"]["input"] = json::json!("-0.000001");
    body["reason"] = json::json!(" ");
    assert!(parse_correction(&json::to_vec(&body).unwrap(), &|_| true, true).is_err());
}

#[test]
fn adjustment_audit_reads_host_answer_only_and_preserves_known_applied() {
    assert_eq!(
        super::super::super::adjustment_audit_outcome(None, false),
        busbar_kernel::audit_ring::OUTCOME_REJECTED
    );
    let receipt = Receipt {
        operation_id: "action".into(),
        actor: "actor".into(),
        target: "key".into(),
        fingerprint: "digest".into(),
        reason_hash: "digest".into(),
        effect: "applied".into(),
        status: 409,
    };
    let response = answer(&receipt).unwrap();
    assert_eq!(
        super::super::super::adjustment_audit_outcome(Some(&response), false),
        busbar_kernel::audit_ring::OUTCOME_APPLIED
    );
}

/// ADMIN-API-1.6-ONE-MODEL §10.2 (Console M-31): the adjust outcome is in the body only. No
/// `x-busbar-adjust-effect` or `x-busbar-receipt-durable` response header; the body carries
/// `effect` and `receipt_durable`.
#[test]
fn adjust_outcome_is_in_the_body_not_in_headers() {
    let receipt = Receipt {
        operation_id: "action".into(),
        actor: "actor".into(),
        target: "key".into(),
        fingerprint: "digest".into(),
        reason_hash: "digest".into(),
        effect: "applied".into(),
        status: 200,
    };
    let response = answer(&receipt).unwrap();
    assert!(
        !response
            .headers
            .iter()
            .any(|(name, _)| name.starts_with("x-busbar-")),
        "the outcome rides no x-busbar header: {:?}",
        response.headers
    );
    let doc: json::Value = json::parse_value(&response.body).unwrap();
    assert_eq!(doc["effect"], "applied");
    assert_eq!(doc["receipt_durable"], true);
}
