// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[tokio::test]
async fn actual_replay_claim_is_once_per_admission_and_denied_after_exit_or_deadline() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let core = crate::real_store::core().await;
    let gov = Arc::new(
        crate::governance::GovState::new_with_core(core, None, None)
            .await
            .unwrap(),
    );
    let now = crate::store::now();
    let identity = VerifiedIdentity {
        replay: Some(Box::new(busbar_contract::auth_calls::Replay {
            key: format!("inbound-owner-{}", crate::door::op_id().counter()),
            ttl_secs: 60,
        })),
        ..Default::default()
    };
    let claim = || ReplayAdmission {
        pending: crate::auth::PendingClaim::for_identity(
            &"actual-owner-policy".into(),
            &identity,
            Some(gov.clone()),
            now,
        )
        .unwrap(),
        won: tokio::sync::OnceCell::new(),
        execution: std::sync::OnceLock::new(),
    };
    let alive = AtomicBool::new(true);
    let replay = claim();
    assert!(claim_request_replay(&alive, Some(&replay), None).await);
    assert!(
        claim_request_replay(&alive, Some(&replay), None).await,
        "one admission reuses its settled claim"
    );
    assert!(
        !claim_request_replay(&alive, Some(&claim()), None).await,
        "a distinct admission cannot claim the same actual Store key"
    );
    alive.store(false, Ordering::Release);
    assert!(
        !claim_request_replay(&alive, Some(&replay), None).await,
        "an exited admission loses even a settled win"
    );
    assert!(!claim_request_replay(&alive, None, None).await);
    alive.store(true, Ordering::Release);
    assert!(claim_request_replay(&alive, None, None).await);
    assert!(
        !claim_request_replay(&alive, Some(&replay), Some(std::time::Instant::now())).await,
        "expired replay admission cannot reuse a settled win"
    );
}
