// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::json;
use busbar_contract::json::JsonValueTrait as _;

#[test]
fn exchange_ok_body_includes_base_url_equal_to_public_url() {
    let issued = IssuedKey {
        secret: busbar_contract::redacted::Secret::new("sk-busbar-abc".to_string()),
        key_id: "kid-1".into(),
        group: "eng".into(),
        exp: 1234567890,
    };
    let public_url = "https://busbar.example.com";
    let body = json::to_value(&exchange_ok_body(&issued, public_url)).unwrap();
    assert_eq!(body["base_url"], public_url);
    assert_eq!(body["api_key"], "sk-busbar-abc");
    assert_eq!(body["key_id"], "kid-1");
    assert_eq!(body["group"], "eng");
    assert_eq!(body["exp"], 1234567890u64);

    assert!(!body["base_url"].as_str().unwrap().ends_with("/v1"));
}

#[tokio::test]
async fn mode_refused_exchange_leaves_its_verified_identitys_replay_claim_unclaimed() {
    use busbar_contract::auth_calls::{Replay, VerifiedIdentity};
    use std::sync::Arc;

    let actual = crate::real_store::core().await;
    let gov = Arc::new(
        crate::governance::GovState::new_with_core(
            actual.clone(),
            None,
            Some(crate::governance::signing::TokenSigner::from_secret_bytes(
                &[7u8; 32],
                crate::governance::signing::DEFAULT_KID,
            )),
        )
        .await
        .expect("actual governance constructs"),
    );
    let mut principal = crate::auth::Principal::from_id("sam");
    principal.roles = vec!["eng".to_string()];
    let verdict = crate::auth::ChainVerdict::Identified {
        module: "mode-replay-idp".into(),
        principal,
        resolved: None,
        signed_authority: None,
    };
    let bindings = std::collections::BTreeMap::from([(
        "mode-replay-idp".to_string(),
        std::collections::BTreeMap::from([(
            "eng".to_string(),
            crate::config::RoleBindingCfg {
                group: Some("team".to_string()),
                ..Default::default()
            },
        )]),
    )]);
    let policy = crate::governance::mint_policy::MintPolicy {
        block_binding_modes: Some(vec![crate::governance::SELF_KEY_BINDING_MODE_APP.into()]),
        ..Default::default()
    };
    let replay = Replay {
        key: "self-mode-refused".to_string(),
        ttl_secs: 300,
    };
    let identity = VerifiedIdentity {
        subject: "sam".to_string(),
        groups: vec!["eng".to_string()],
        replay: Some(Box::new(replay.clone())),
        ..Default::default()
    };
    let now = busbar_kernel::store::now();
    for _ in 0..2 {
        let pending = crate::auth::PendingClaim::for_identity(
            &"mode-replay-idp".into(),
            &identity,
            Some(gov.clone()),
            now,
        );
        let claim = async {
            match &pending {
                Some(pending) => pending.win().await,
                None => true,
            }
        };
        let error = match admit_exchange_mint(
            &verdict,
            &bindings,
            &policy,
            3600,
            Some(&gov),
            &crate::auth::login_limits::LoginGuard::default(),
            claim,
        )
        .await
        {
            Ok(_) => {
                panic!("the mode policy must refuse before claiming the verified replay identity")
            }
            Err(error) => error,
        };
        let response = refusal(&error, true);
        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    }
    assert!(gov.all_keys_async().await.unwrap().is_empty());
    assert!(
        crate::auth::replay_claimed(Some(&gov), "mode-replay-idp", &replay, now).await,
        "the refused exchanges leave the verified replay claim available"
    );
    assert!(
        !crate::auth::replay_claimed(Some(&gov), "mode-replay-idp", &replay, now).await,
        "the attached actual Store really enforces replay claims"
    );
}

#[tokio::test]
async fn dpop_refusal_names_the_sender_constraint() {
    crate::issuer::issuer_seam_tests::owner();
    let response = refusal(
        &ExchangeError::SenderConstraint(crate::auth::sender::Refusal::Unverifiable),
        true,
    );
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    let body: json::Value = json::parse_value(&bytes).unwrap();
    assert_eq!(
        (status, body),
        (
            401,
            json::json!({
                "error": "sender_constrained",
                "error_description": "This deployment does not verify DPoP proofs, so a \
                    DPoP-bound or DPoP-scheme presentation cannot be accepted (RFC 9449). \
                    Present an unbound bearer token.",
            })
        )
    );
}

#[tokio::test]
async fn exchange_answers_a_held_subject_403_with_a_coded_body() {
    use crate::governance::SelfMintRefusal;
    for (reason, detail) in [
        (
            SelfMintRefusal::Disabled,
            "an administrator disabled it; ask your Busbar administrator to re-enable or delete it",
        ),
        (
            SelfMintRefusal::Revoked,
            "an administrator revoked it, and a revoked key is never re-enabled; ask your Busbar \
             administrator to delete it so your next sign-in issues a new key",
        ),
        (
            SelfMintRefusal::OtherProvider,
            "it was issued through a different sign-in provider; sign in with that provider, or \
             ask your Busbar administrator to delete it",
        ),
        (
            SelfMintRefusal::Held,
            "your account is on hold; ask your Busbar administrator",
        ),
    ] {
        let response = refusal(&ExchangeError::Held(reason), true);
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: json::Value = json::parse_value(&bytes).unwrap();
        assert_eq!(
            (status, body),
            (
                403,
                json::json!({
                    "error": format!(
                        "BUSBAR-4043: your self-serve key is on hold: {detail}. See \
                         https://getbusbar.com/docs/1.6/errors/BUSBAR-4043"
                    )
                })
            ),
            "{reason:?}: the flat data-plane envelope carries the coded reason"
        );
    }
}

#[tokio::test]
async fn exchange_verifier_outcome_projection_preserves_failed_and_faulted_503() {
    // A data chain whose verifier failed, faulted or was full answers `Unavailable`
    // (`native_data::judge_head`): never a denial.
    // An unpaid credential head (CRED-ONCE) is answered as the capacity failure it was before.
    for unavailable in [
        DataRefused::Unavailable,
        DataRefused::Capacity,
        DataRefused::UnpaidCredentials,
    ] {
        let response = judged_refusal(unavailable, true);
        assert_eq!(
            (
                response.status().as_u16(),
                response
                    .headers()
                    .get("retry-after")
                    .map(|value| value.to_str().unwrap())
            ),
            (503, Some("1")),
            "failed/faulted exchange:503 +Retry-After (SIGN-auth-kind 2026-10-30)"
        );
    }
    assert_eq!(
        judged_refusal(DataRefused::Credential, true)
            .status()
            .as_u16(),
        401,
        "an unverified exchange is the one 401"
    );
}

/// Route table R06 (`POST /auth/token`): an exchange nobody verified is answered with the one
/// unverified answer every route and no route gives: the same status, content type and bytes, and
/// a `WWW-Authenticate` (RFC 9110 section 15.5.2), with RFC 6750's `error="invalid_token"` only
/// when a credential was presented. A sender-constraint 401 keeps its RFC 9449 body and states the
/// challenge too.
#[tokio::test]
async fn an_unverified_exchange_is_the_one_unverified_answer() {
    for presented in [false, true] {
        let core = crate::auth::core_answer::unverified(presented, None);
        for response in [
            refusal(&ExchangeError::Unauthorized, presented),
            judged_refusal(DataRefused::Credential, presented),
            judged_refusal(DataRefused::Policy, presented),
        ] {
            assert_eq!(response.status().as_u16(), core.status, "{presented}");
            for (name, value) in &core.fields {
                let name = std::str::from_utf8(name).unwrap();
                assert_eq!(
                    response.headers().get(name).map(|v| v.as_bytes().to_vec()),
                    Some(value.clone()),
                    "{name} ({presented})"
                );
            }
            let bytes = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            assert_eq!(bytes.as_ref(), core.body.as_slice(), "{presented}");
        }
    }
    let absent = refusal(&ExchangeError::Unauthorized, false);
    assert_eq!(
        absent.headers().get("www-authenticate").unwrap(),
        crate::auth::core_answer::GENERIC_CHALLENGE
    );
    let rejected = refusal(&ExchangeError::Unauthorized, true);
    assert_eq!(
        rejected.headers().get("www-authenticate").unwrap(),
        "Bearer error=\"invalid_token\""
    );
    let bound = refusal(
        &ExchangeError::SenderConstraint(crate::auth::sender::Refusal::Unverifiable),
        true,
    );
    assert_eq!(
        bound.headers().get("www-authenticate").unwrap(),
        "Bearer error=\"invalid_token\""
    );
}

struct ReplayBackend {
    inner: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    lose: std::sync::atomic::AtomicBool,
    delivery_clock: std::sync::atomic::AtomicU64,
    original: std::sync::Mutex<Option<[u8; 32]>>,
}
impl busbar_contract::persistence::PersistenceBackend for ReplayBackend {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.inner.info()
    }
    fn read(
        &self,
        request: std::sync::Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        self.inner.read(request)
    }
    fn scan(
        &self,
        request: std::sync::Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        self.inner.scan(request)
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        Box::pin(async move {
            let mut clock = self.inner.clock(dataset).await?;
            let advanced = self
                .delivery_clock
                .load(std::sync::atomic::Ordering::SeqCst);
            if advanced != 0 {
                clock.unix_seconds = advanced;
            }
            Ok(clock)
        })
    }
    fn commit(
        &self,
        candidate: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        Box::pin(async move {
            let replay = candidate.candidate().mutations.iter().any(|mutation| {
                let busbar_contract::persistence::Mutation::Put { address, .. } = mutation else {
                    return false;
                };
                crate::persistence::keys::components(&address.key, b'C').is_ok_and(|parts| {
                    parts.len() == 4
                        && parts[1] == b"busbar.auth-replay"
                        && parts[2] == b"auth-replay"
                })
            });
            let fingerprint = candidate.fingerprint();
            if replay {
                let mut original = self.original.lock().unwrap();
                if let Some(original) = *original {
                    assert_eq!(
                        fingerprint, original,
                        "an uncertain replay keeps the exact original candidate and expiry"
                    );
                } else {
                    *original = Some(fingerprint);
                }
            }
            let result = self.inner.commit(candidate, key).await?;
            if replay
                && self.lose.swap(false, std::sync::atomic::Ordering::SeqCst)
                && matches!(result, busbar_contract::persistence::Decision::Applied(_))
            {
                return Err(busbar_contract::persistence::Failure::Unknown);
            }
            Ok(result)
        })
    }
}

#[tokio::test]
async fn concurrent_auth_replay_admission_delivers_one_win_including_retained_unknown() {
    use std::sync::Arc;
    for (lose, expires_before_delivery) in [(false, false), (true, false), (true, true)] {
        let backend = Arc::new(ReplayBackend {
            inner: crate::real_store::native_backend().await,
            lose: std::sync::atomic::AtomicBool::new(false),
            delivery_clock: std::sync::atomic::AtomicU64::new(0),
            original: std::sync::Mutex::new(None),
        });
        let core = crate::real_store::core_over(backend.clone()).await;
        let gov = Arc::new(
            crate::governance::GovState::new_with_core(core, None, None)
                .await
                .unwrap(),
        );
        let replay = busbar_contract::auth_calls::Replay {
            key: "one-verified-request".into(),
            ttl_secs: 300,
        };
        let now = crate::store::now();
        for ttl_secs in [u64::MAX, u64::MAX - now] {
            let unbounded = busbar_contract::auth_calls::Replay {
                key: "unbounded-window".into(),
                ttl_secs,
            };
            assert!(
                !crate::auth::replay_claimed(Some(&gov), "provider", &unbounded, now).await,
                "overflow and an unbounded native deadline must not create replay records"
            );
        }
        if lose {
            backend
                .lose
                .store(true, std::sync::atomic::Ordering::SeqCst);
            assert!(
                !crate::auth::replay_claimed(Some(&gov), "provider", &replay, now).await,
                "an uncertain consume grants no auth admission"
            );
        }
        if expires_before_delivery {
            backend.delivery_clock.store(
                now + replay.ttl_secs + 1,
                std::sync::atomic::Ordering::SeqCst,
            );
        }
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let mut contenders = Vec::new();
        for _ in 0..2 {
            let (gov, replay, barrier) = (gov.clone(), replay.clone(), barrier.clone());
            contenders.push(tokio::spawn(async move {
                barrier.wait().await;
                crate::auth::replay_claimed(Some(&gov), "provider", &replay, now).await
            }));
        }
        barrier.wait().await;
        let mut admitted = 0;
        for contender in contenders {
            admitted += usize::from(contender.await.unwrap());
        }
        assert_eq!(
            admitted,
            usize::from(!expires_before_delivery),
            "only one eligible fresh auth invocation receives the claim's win"
        );
        assert!(
            !crate::auth::replay_claimed(Some(&gov), "provider", &replay, now).await,
            "later invocations cannot share the original Applied result"
        );
    }
}

// C4: every exchange refusal carries a published BUSBAR code in its body and writes one rejected
// audit row (never the token), rate limited per (principal, reason) per 60 s.

async fn refusal_body(error: &ExchangeError) -> (u16, String) {
    let response = refusal(error, true);
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body: json::Value = json::parse_value(&bytes).unwrap();
    (status, body["error"].as_str().unwrap().to_string())
}

#[tokio::test]
async fn exchange_policy_refusals_carry_a_published_busbar_code() {
    for (error, code) in [
        (ExchangeError::SelfMintDisabled, "BUSBAR-4060"),
        (ExchangeError::Unbound, "BUSBAR-4061"),
        (
            ExchangeError::OverCeiling("secret ceiling detail".into()),
            "BUSBAR-4062",
        ),
        (ExchangeError::BadSubject, "BUSBAR-4012"),
    ] {
        let (status, text) = refusal_body(&error).await;
        assert_eq!(status, 403, "{error:?}");
        assert!(
            text.starts_with(&format!("{code}: ")),
            "{error:?} must answer with {code}: {text}"
        );
        assert!(
            text.ends_with(&format!("https://getbusbar.com/docs/1.6/errors/{code}")),
            "{error:?} links its docs page: {text}"
        );
        assert!(
            !text.contains("secret ceiling detail"),
            "the policy detail is never echoed"
        );
    }
}

/// BUSBAR-4001: a mint that fails inside busbar answers 500 under its code, and never the detail.
#[tokio::test]
async fn a_failed_exchange_mint_answers_500_with_busbar_4001() {
    let error = ExchangeError::MintFailed("secret keystore detail".into());
    let (status, text) = refusal_body(&error).await;
    assert_eq!(status, 500);
    assert!(
        text.starts_with("BUSBAR-4001: ")
            && text.ends_with("https://getbusbar.com/docs/1.6/errors/BUSBAR-4001"),
        "a failed mint answers with BUSBAR-4001: {text}"
    );
    assert!(
        !text.contains("secret keystore detail"),
        "the failure detail is logged, never answered"
    );
}

struct Fixture {
    module: String,
    id: String,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let n = busbar_kernel::door::op_id().counter();
        Fixture {
            module: format!("c4-{tag}-idp-{n}"),
            id: format!("c4-{tag}-sub-{n}"),
        }
    }
    fn verdict(&self, id: &str) -> crate::auth::ChainVerdict {
        let mut principal = crate::auth::Principal::from_id(id);
        principal.roles = vec!["eng".to_string()];
        crate::auth::ChainVerdict::Identified {
            module: self.module.as_str().into(),
            principal,
            resolved: None,
            signed_authority: None,
        }
    }
    fn bindings(&self) -> crate::config::RoleBindings {
        std::collections::BTreeMap::from([(
            self.module.clone(),
            std::collections::BTreeMap::from([(
                "eng".to_string(),
                crate::config::RoleBindingCfg {
                    group: Some("team".to_string()),
                    ..Default::default()
                },
            )]),
        )])
    }
    fn resource(&self, reason: &str) -> String {
        format!("exchange:{}#{reason}", self.module)
    }
}

async fn exchange_gov() -> std::sync::Arc<crate::governance::GovState> {
    std::sync::Arc::new(
        crate::governance::GovState::new_with_core(
            crate::real_store::core().await,
            None,
            Some(crate::governance::signing::TokenSigner::from_secret_bytes(
                &[7u8; 32],
                crate::governance::signing::DEFAULT_KID,
            )),
        )
        .await
        .expect("governance constructs"),
    )
}

async fn rows_for(resource: &str) -> Vec<crate::audit_ring::AuditEntry> {
    crate::audit::auditlog::flush_pending()
        .await
        .expect("the refusal's audit record is confirmed");
    crate::audit::auditlog::AUDIT_LOG.list_filtered(
        0,
        usize::MAX,
        Some("self_serve.mint"),
        Some(resource),
    )
}

async fn run_admit(
    refusals: &crate::auth::login_limits::LoginGuard,
    verdict: &crate::auth::ChainVerdict,
    bindings: &crate::config::RoleBindings,
    policy: &crate::governance::mint_policy::MintPolicy,
    gov: &std::sync::Arc<crate::governance::GovState>,
    claim_wins: bool,
) -> Result<(), ExchangeError> {
    admit_exchange_mint(
        verdict,
        bindings,
        policy,
        3600,
        Some(gov),
        refusals,
        async move { claim_wins },
    )
    .await
    .map(|_| ())
}

#[tokio::test]
async fn each_exchange_refusal_writes_one_rejected_audit_row() {
    crate::audit::auditlog::ensure_global_audit_stream_registered().await;
    let gov = exchange_gov().await;
    // The test's own audit gate (the node's is the login guard's).
    let refusals = crate::auth::login_limits::LoginGuard::default();

    let f = Fixture::new("disabled");
    let policy = crate::governance::mint_policy::MintPolicy {
        self_mint: Some(false),
        ..Default::default()
    };
    let verdict = f.verdict(&f.id);
    assert_eq!(
        run_admit(&refusals, &verdict, &f.bindings(), &policy, &gov, true).await,
        Err(ExchangeError::SelfMintDisabled)
    );
    let rows = rows_for(&f.resource("self_mint_disabled")).await;
    assert_eq!(rows.len(), 1, "self_mint_disabled: {rows:?}");
    assert_eq!(
        (rows[0].outcome.as_str(), rows[0].principal.as_str()),
        ("rejected", f.id.as_str())
    );

    let f = Fixture::new("unbound");
    let verdict = f.verdict(&f.id);
    assert_eq!(
        run_admit(
            &refusals,
            &verdict,
            &Default::default(),
            &Default::default(),
            &gov,
            true
        )
        .await,
        Err(ExchangeError::Unbound)
    );
    let rows = rows_for(&f.resource("unbound")).await;
    assert_eq!(rows.len(), 1, "unbound: {rows:?}");
    assert_eq!(rows[0].outcome, "rejected");
    assert_eq!(rows[0].principal, f.id);

    let f = Fixture::new("ceiling");
    let policy = crate::governance::mint_policy::MintPolicy {
        block_binding_modes: Some(vec![crate::governance::SELF_KEY_BINDING_MODE_APP.into()]),
        ..Default::default()
    };
    let verdict = f.verdict(&f.id);
    assert!(matches!(
        run_admit(&refusals, &verdict, &f.bindings(), &policy, &gov, true).await,
        Err(ExchangeError::OverCeiling(_))
    ));
    let rows = rows_for(&f.resource("over_ceiling")).await;
    assert_eq!(rows.len(), 1, "over_ceiling: {rows:?}");
    assert_eq!(rows[0].outcome, "rejected");
    assert_eq!(rows[0].principal, f.id);

    let f = Fixture::new("badsub");
    let verdict = f.verdict("vk_reserved");
    assert_eq!(
        run_admit(
            &refusals,
            &verdict,
            &f.bindings(),
            &Default::default(),
            &gov,
            true
        )
        .await,
        Err(ExchangeError::BadSubject)
    );
    let rows = rows_for(&f.resource("bad_subject")).await;
    assert_eq!(rows.len(), 1, "bad_subject: {rows:?}");
    assert_eq!(rows[0].outcome, "rejected");
    assert!(
        !rows[0].principal.contains("vk_reserved"),
        "an unsafe subject is never written into the row"
    );

    let f = Fixture::new("replay");
    let verdict = f.verdict(&f.id);
    let lost = run_admit(
        &refusals,
        &verdict,
        &f.bindings(),
        &Default::default(),
        &gov,
        false,
    )
    .await;
    assert!(lost.is_err(), "a lost replay claim refuses");
    let rows = rows_for(&f.resource("replay_lost")).await;
    assert_eq!(rows.len(), 1, "replay_lost: {rows:?}");
    assert_eq!(rows[0].outcome, "rejected");
    assert_eq!(rows[0].principal, f.id);
}

#[tokio::test]
async fn exchange_refusal_audit_is_rate_limited_per_principal_and_reason() {
    crate::audit::auditlog::ensure_global_audit_stream_registered().await;
    let gov = exchange_gov().await;
    // The test's own audit gate (the node's is the login guard's).
    let refusals = crate::auth::login_limits::LoginGuard::default();
    let f = Fixture::new("rate");
    let verdict = f.verdict(&f.id);
    for _ in 0..5 {
        let _ = run_admit(
            &refusals,
            &verdict,
            &Default::default(),
            &Default::default(),
            &gov,
            true,
        )
        .await;
    }
    assert_eq!(
        rows_for(&f.resource("unbound")).await.len(),
        1,
        "five identical refusals inside a window write one row"
    );
    let other = f.verdict(&format!("{}-other", f.id));
    let _ = run_admit(
        &refusals,
        &other,
        &Default::default(),
        &Default::default(),
        &gov,
        true,
    )
    .await;
    assert_eq!(
        rows_for(&f.resource("unbound")).await.len(),
        2,
        "another principal is its own window"
    );
}

#[tokio::test]
async fn a_successful_exchange_admission_writes_no_refusal_row() {
    crate::audit::auditlog::ensure_global_audit_stream_registered().await;
    let gov = exchange_gov().await;
    // The test's own audit gate (the node's is the login guard's).
    let refusals = crate::auth::login_limits::LoginGuard::default();
    let f = Fixture::new("ok");
    let verdict = f.verdict(&f.id);
    assert!(run_admit(
        &refusals,
        &verdict,
        &f.bindings(),
        &Default::default(),
        &gov,
        true
    )
    .await
    .is_ok());
    for reason in [
        "self_mint_disabled",
        "unbound",
        "over_ceiling",
        "bad_subject",
        "replay_lost",
    ] {
        assert!(rows_for(&f.resource(reason)).await.is_empty(), "{reason}");
    }
}

#[tokio::test]
async fn suppressed_exchange_refusal_repeats_are_counted_not_lost() {
    crate::audit::auditlog::ensure_global_audit_stream_registered().await;
    // The gate's clock is in seconds; its windows are whole minutes.
    const S: u64 = 1;
    let f = Fixture::new("count");
    // The test's own gate: the process sweep never moves its injected clock.
    let guard = crate::auth::login_limits::LoginGuard::default();
    let table = &guard;
    let at = |secs: u64| {
        audit_exchange_refusal_at(table, &ExchangeError::Unbound, &f.module, &f.id, secs * S)
    };
    at(120);
    at(121);
    at(150);
    at(179);
    assert_eq!(
        rows_for(&f.resource("unbound")).await.len(),
        1,
        "one row for the window"
    );
    at(181);
    let rows = rows_for(&f.resource("unbound;suppressed=3")).await;
    assert_eq!(rows.len(), 1, "the next row states suppressed=3: {rows:?}");
    at(250);
    assert_eq!(
        rows_for(&f.resource("unbound")).await.len(),
        2,
        "the count was reset after it was stated"
    );
}

/// CODES-C4 (designer 1, point 1): `SelfMintDisabled` and `Unbound` are raised before the subject
/// safety check, so an unsafe subject refused for either reason must still never be written: the
/// row is attributed to the host and the window is keyed by module alone.
#[tokio::test]
async fn an_unsafe_subject_is_never_written_whatever_the_refusal_reason() {
    crate::audit::auditlog::ensure_global_audit_stream_registered().await;
    let gov = exchange_gov().await;
    // The test's own audit gate (the node's is the login guard's).
    let refusals = crate::auth::login_limits::LoginGuard::default();

    let f = Fixture::new("unsafe-off");
    let subject = format!("vk_{}", f.id);
    let policy = crate::governance::mint_policy::MintPolicy {
        self_mint: Some(false),
        ..Default::default()
    };
    let verdict = f.verdict(&subject);
    assert_eq!(
        run_admit(&refusals, &verdict, &f.bindings(), &policy, &gov, true).await,
        Err(ExchangeError::SelfMintDisabled)
    );
    let rows = rows_for(&f.resource("self_mint_disabled")).await;
    assert_eq!(rows.len(), 1, "self_mint_disabled: {rows:?}");
    assert_eq!(
        rows[0].principal,
        crate::audit::auditlog::PLUGIN_REFUSAL_PRINCIPAL,
        "an unsafe subject refused as disabled is attributed to the host"
    );

    let f = Fixture::new("unsafe-unbound");
    let unbound_subject = format!("{}/route", f.id);
    let verdict = f.verdict(&unbound_subject);
    assert_eq!(
        run_admit(
            &refusals,
            &verdict,
            &Default::default(),
            &Default::default(),
            &gov,
            true
        )
        .await,
        Err(ExchangeError::Unbound)
    );
    let rows = rows_for(&f.resource("unbound")).await;
    assert_eq!(rows.len(), 1, "unbound: {rows:?}");
    assert_eq!(
        rows[0].principal,
        crate::audit::auditlog::PLUGIN_REFUSAL_PRINCIPAL,
        "an unsafe subject refused as unbound is attributed to the host"
    );

    for written in [&subject, &unbound_subject] {
        assert!(
            crate::audit::auditlog::AUDIT_LOG
                .list_filtered(0, usize::MAX, Some("self_serve.mint"), None)
                .iter()
                .all(|row| !row.principal.contains(written.as_str())
                    && !row.resource.contains(written.as_str())),
            "the unsafe subject {written:?} is in no audit row"
        );
        assert!(
            refusals
                .audit_gates()
                .exchange
                .latches
                .iter()
                .all(|(action, subjects)| !action.contains(written.as_str())
                    && subjects.keys().all(|principal| principal != written)),
            "the unsafe subject {written:?} is no window key"
        );
    }
}

/// The gate's window and clock are in seconds.
const WINDOW_S: u64 = REFUSAL_AUDIT_WINDOW_SECS;
const SEC: u64 = 1;

/// CODES-C4 (designer 1, point 2): a count owed by a key nobody refuses again is written by itself
/// once its window has expired, with no further refusal of that key.
#[tokio::test]
async fn a_suppressed_count_is_written_without_another_refusal_of_that_key() {
    crate::audit::auditlog::ensure_global_audit_stream_registered().await;
    let guard = crate::auth::login_limits::LoginGuard::default();
    let table = &guard;
    let f = Fixture::new("owed");
    // Inside one window of the gate (whole minutes).
    for secs in [120, 121, 122] {
        audit_exchange_refusal_at(table, &ExchangeError::Unbound, &f.module, &f.id, secs * SEC);
    }
    assert_eq!(rows_for(&f.resource("unbound")).await.len(), 1);
    guard.write_owed(0, (120 + WINDOW_S - 1) * SEC);
    assert!(
        rows_for(&f.resource("unbound;suppressed=2"))
            .await
            .is_empty(),
        "a window still open owes nothing yet"
    );
    guard.write_owed(0, (120 + WINDOW_S) * SEC);
    let rows = rows_for(&f.resource("unbound;suppressed=2")).await;
    assert_eq!(
        rows.len(),
        1,
        "the owed count is written by the sweep: {rows:?}"
    );
    assert_eq!(rows[0].outcome, "rejected");
    assert_eq!(rows[0].principal, f.id);
    guard.write_owed(0, (120 + 3 * WINDOW_S) * SEC);
    assert_eq!(
        rows_for(&f.resource("unbound;suppressed=2")).await.len(),
        1,
        "an owed count is written once"
    );
}

/// CODES-C4 (designer 1, point 2): every window, owing a count or not, leaves the table once it has
/// expired, so a full table never stays full.
#[tokio::test]
async fn the_table_empties_after_the_windows_expire() {
    crate::audit::auditlog::ensure_global_audit_stream_registered().await;
    let guard = crate::auth::login_limits::LoginGuard::default();
    let table = &guard;
    let f = Fixture::new("empties");
    for n in 0..8u64 {
        let id = format!("{}-{n}", f.id);
        audit_exchange_refusal_at(table, &ExchangeError::Unbound, &f.module, &id, 120 * SEC);
        if n.is_multiple_of(2) {
            audit_exchange_refusal_at(table, &ExchangeError::Unbound, &f.module, &id, 121 * SEC);
        }
    }
    assert_eq!(table.audit_gates().exchange.latched, 8);
    guard.write_owed(0, (121 + WINDOW_S) * SEC);
    assert!(
        table.audit_gates().exchange.latches.is_empty(),
        "expired windows are removed, those that owed a count included"
    );
    assert_eq!(
        rows_for(&f.resource("unbound;suppressed=1")).await.len(),
        4,
        "each owed count was written before its window left"
    );
}

/// A full table never turns a flood of distinct subjects into unlimited rows: past the cap (no
/// window expired) every new subject is counted under its module and reason with no subject, so
/// fifty new subjects write one row and count the other forty-nine.
#[tokio::test]
async fn a_full_table_counts_new_subjects_in_one_bucket_never_unlimited() {
    crate::audit::auditlog::ensure_global_audit_stream_registered().await;
    let guard = crate::auth::login_limits::LoginGuard::default();
    let table = &guard;
    let f = Fixture::new("flood");
    {
        // The gate full of latches open in this window.
        use crate::auth::login_limits::node::{Latch, MAX_TRACKED};
        let mut gates = table.audit_gates();
        let windows = &mut gates.exchange;
        for n in 0..MAX_TRACKED {
            windows.first_latch(
                &format!("seed-{n}"),
                "",
                Latch {
                    window: 100 * SEC / WINDOW_S,
                    secs: WINDOW_S,
                    owed: 0,
                    first_until: 0,
                },
            );
        }
    }
    for n in 0..50u64 {
        let id = format!("{}-{n}", f.id);
        audit_exchange_refusal_at(table, &ExchangeError::Unbound, &f.module, &id, 100 * SEC);
    }
    assert_eq!(
        table.audit_gates().exchange.latched,
        crate::auth::login_limits::node::MAX_TRACKED + 1,
        "past the cap only the subject-less bucket of (module, reason) is added"
    );
    assert_eq!(
        table
            .audit_gates()
            .exchange
            .latches
            .get(&f.resource("unbound"))
            .and_then(|subjects| subjects.get(""))
            .map(|latch| latch.owed),
        Some(49),
        "the other forty-nine refusals are counted in the bucket"
    );
    assert_eq!(
        rows_for(&f.resource("unbound")).await.len(),
        1,
        "one row for fifty refusals of fifty new subjects"
    );
}

#[derive(Clone, Default)]
struct WarnBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for WarnBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The token-exchange WARN lines (and above) `refuse` logs.
fn warn_lines(refuse: impl FnOnce()) -> Vec<String> {
    let buf = WarnBuf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        refuse();
    });
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    text.lines()
        .filter(|line| line.contains("token-exchange"))
        .map(str::to_string)
        .collect()
}

/// CODES-C4 (designer 1, point 3): a second use of a single-use credential is the one refusal here
/// that can mean a captured credential: 4063 is actionable and logged at WARN, at most once per
/// window per key; the caller still gets the one unverified 401. The other three stay quiet.
#[tokio::test]
async fn a_lost_replay_is_actionable_and_warned_once_per_window() {
    crate::audit::auditlog::ensure_global_audit_stream_registered().await;
    assert!(matches!(
        crate::diagnostics::TOKEN_EXCHANGE_REPLAY_LOST.severity,
        crate::diagnostics::Severity::Actionable
    ));
    for quiet in [
        &crate::diagnostics::TOKEN_EXCHANGE_SELF_MINT_DISABLED,
        &crate::diagnostics::TOKEN_EXCHANGE_UNBOUND,
        &crate::diagnostics::TOKEN_EXCHANGE_OVER_CEILING,
    ] {
        assert!(matches!(
            quiet.severity,
            crate::diagnostics::Severity::BenignRecurring
        ));
    }

    let guard = crate::auth::login_limits::LoginGuard::default();
    let table = &guard;
    let f = Fixture::new("replay-warn");
    let lines = warn_lines(|| {
        for secs in [100, 101, 102] {
            audit_exchange_refusal_at(
                table,
                &ExchangeError::ReplayLost,
                &f.module,
                &f.id,
                secs * SEC,
            );
        }
    });
    assert_eq!(lines.len(), 1, "one WARN per window: {lines:?}");
    assert!(lines[0].contains("WARN"), "{lines:?}");
    assert!(lines[0].contains("BUSBAR-4063"), "{lines:?}");
    let lines = warn_lines(|| {
        audit_exchange_refusal_at(
            table,
            &ExchangeError::ReplayLost,
            &f.module,
            &f.id,
            (100 + WINDOW_S) * SEC,
        );
    });
    assert_eq!(lines.len(), 1, "the next window warns again: {lines:?}");

    let lines = warn_lines(|| {
        for error in [
            ExchangeError::SelfMintDisabled,
            ExchangeError::Unbound,
            ExchangeError::OverCeiling("ceiling".into()),
        ] {
            audit_exchange_refusal_at(table, &error, &f.module, &f.id, 100 * SEC);
        }
    });
    assert!(
        lines.is_empty(),
        "the other three are not warned: {lines:?}"
    );

    let status = unverified(true).status().as_u16();
    assert_eq!(
        refusal(&ExchangeError::ReplayLost, true).status().as_u16(),
        status,
        "a lost replay still answers the one unverified 401"
    );
}

/// CODES-C4 (designer 1, point 2): the refresher's sweep of the one audit gate (the login guard's)
/// runs once a window, so a window expired at `t` is written and gone by `t` plus one window (an
/// owed count waits at most two windows).
#[test]
fn the_refusal_sweep_is_due_again_within_one_window() {
    use crate::refresh::Refreshable as _;
    let now = std::time::Instant::now();
    assert_eq!(
        crate::auth::login_limits::LoginGuard::default().refresh(now),
        now + std::time::Duration::from_secs(REFUSAL_AUDIT_WINDOW_SECS)
    );
}

/// FINISH-g4 round 4 (12), the headless twin of busbar-core-oauth2's
/// `the_minted_key_is_never_in_a_log_line_or_its_debug`: a key the token exchange
/// (`POST /auth/token`) issues is in its answer body only. The issued key's `Debug` is redacted,
/// its audit row names the subject and group and never the key, and nothing logged at any level on
/// the way names it.
#[test]
fn the_headless_minted_key_is_never_in_a_log_line_or_its_debug() {
    const KEY: &str = "sk-busbar-headless-minted-key";
    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let issued = IssuedKey {
            secret: busbar_contract::redacted::Secret::new(KEY.to_string()),
            key_id: "kid-headless".into(),
            group: "user:alice".into(),
            exp: 1_234_567_890,
        };
        assert!(!format!("{issued:?}").contains(KEY), "{issued:?}");
        tracing::debug!(?issued, "the issued key as a log line would show it");
        let row = crate::auth::login::self_key_minted_row(
            "alice",
            &issued.group,
            false,
            TOKEN_EXCHANGE_THROUGH,
        );
        assert!(!format!("{row:?}").contains(KEY), "{row:?}");
        let body = json::to_string(&exchange_ok_body(&issued, "https://busbar.example.com"))
            .expect("the answer serializes");
        assert!(body.contains(KEY), "the key is in the answer body");
    });
    let logged = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(
        logged.contains("the issued key as a log line would show it"),
        "the capture works: {logged}"
    );
    assert!(!logged.contains(KEY), "the key was logged: {logged}");
}

/// BUSBAR-4001 (PD-ERR1): a verified identity whose exchange cannot mint (here the node runs no
/// governance, so no key can be issued) is answered 500 with the coded line `BUSBAR-4001: could not
/// issue a key` (its page last), and the mint failure is logged at ERROR under BUSBAR-4001 (the
/// failure detail is in the log line, never the body).
#[tokio::test]
async fn err_busbar_4001_exchange_mint_failure_logs_the_code_and_answers_500() {
    #[derive(Clone, Default)]
    struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut principal = crate::auth::Principal::from_id("err4001-sam");
    principal.roles = vec!["eng".to_string()];
    let verdict = crate::auth::ChainVerdict::Identified {
        module: "err4001-idp".into(),
        principal,
        resolved: None,
        signed_authority: None,
    };
    let bindings = std::collections::BTreeMap::from([(
        "err4001-idp".to_string(),
        std::collections::BTreeMap::from([(
            "eng".to_string(),
            crate::config::RoleBindingCfg {
                group: Some("team".to_string()),
                ..Default::default()
            },
        )]),
    )]);
    let error = match admit_exchange_mint(
        &verdict,
        &bindings,
        &crate::governance::mint_policy::MintPolicy::default(),
        3600,
        None,
        &crate::auth::login_limits::LoginGuard::default(),
        async { true },
    )
    .await
    {
        Ok(_) => panic!("with no governance the exchange cannot mint"),
        Err(error) => error,
    };
    assert!(
        matches!(error, ExchangeError::MintFailed(_)),
        "the mint failure is MintFailed: {error:?}"
    );
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let response = tracing::subscriber::with_default(subscriber, || refusal(&error, true));
    let logged = String::from_utf8(lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone())
        .expect("UTF-8 log lines");
    assert_eq!(
        crate::diagnostics::TOKEN_EXCHANGE_MINT_FAILED
            .banner()
            .to_string(),
        "BUSBAR-4001"
    );
    let coded: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("diag=BUSBAR-4001"))
        .collect();
    assert_eq!(coded.len(), 1, "one coded mint-failure line: {logged}");
    assert!(coded[0].contains("ERROR"), "logged at ERROR: {logged}");
    assert!(coded[0].contains("token-exchange mint failed"), "{logged}");
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body: json::Value = json::parse_value(&bytes).unwrap();
    assert_eq!(
        (status, body),
        (
            500,
            json::json!({
                "error": "BUSBAR-4001: could not issue a key. See https://getbusbar.com/docs/1.6/errors/BUSBAR-4001"
            })
        ),
        "the client sees a coded 500 with no store detail"
    );
}

/// LIM-REFUSAL_AUDIT_WINDOW_SECS: one (module, principal, reason) refusal is one audit row for
/// exactly 60 seconds: a repeat 59 seconds after the window opened is counted, not written; at
/// 60 seconds a new window writes the next row, stating what the last one held back.
#[tokio::test]
async fn refusal_audit_window_secs_holds_at_its_boundary() {
    crate::audit::auditlog::ensure_global_audit_stream_registered().await;
    assert_eq!(REFUSAL_AUDIT_WINDOW_SECS, 60);
    let guard = crate::auth::login_limits::LoginGuard::default();
    let f = Fixture::new("window60");
    let at = |secs: u64| {
        audit_exchange_refusal_at(&guard, &ExchangeError::Unbound, &f.module, &f.id, secs)
    };
    // A window start: the gate's windows are whole minutes.
    at(600);
    assert_eq!(rows_for(&f.resource("unbound")).await.len(), 1);
    at(600 + 60 - 1);
    assert_eq!(
        rows_for(&f.resource("unbound")).await.len(),
        1,
        "59 seconds on: the same window, no second row"
    );
    assert!(rows_for(&f.resource("unbound;suppressed=1"))
        .await
        .is_empty());
    at(600 + 60);
    let next = rows_for(&f.resource("unbound;suppressed=1")).await;
    assert_eq!(
        next.len(),
        1,
        "at exactly 60 seconds a new window writes the next row: {next:?}"
    );
}

#[derive(Clone, Default)]
struct MintLog(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for MintLog {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// BUSBAR-4001: a self-serve mint that fails is logged once as an error naming the failure, and
/// the caller is answered 500 "could not issue a key" (the detail never reaches the caller).
#[test]
fn a_failed_self_serve_mint_logs_busbar_4001_and_answers_500() {
    let log = MintLog::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let response = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        refusal(&ExchangeError::MintFailed("store said no".into()), true)
    });
    assert_eq!(
        response.status(),
        axum::http::StatusCode::INTERNAL_SERVER_ERROR
    );
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert_eq!(text.matches("diag=BUSBAR-4001").count(), 1, "{text:?}");
    assert!(text.contains("ERROR"), "{text:?}");
    assert!(text.contains("store said no"), "{text:?}");
}
