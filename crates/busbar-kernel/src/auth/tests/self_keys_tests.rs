// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use super::super::self_keys::{
    admit_self_mint, mint_provisioned_self_key, resolve_exchange, ExchangeError,
};
use super::super::{ChainVerdict, Principal};
use crate::config::{RoleBindingCfg, RoleBindings};
use crate::governance::{GovState, SelfMintOp, SelfMintRefusal};
use busbar_contract::persistence::{
    BackendInfo, Call, ClockObservation, DatasetId, Decision, Failure, Page, PersistenceBackend,
    PreparedCandidate, Read, ReadResult, Scan,
};

const SEED: [u8; 32] = [7u8; 32];

async fn gov() -> Arc<GovState> {
    Arc::new(
        GovState::new_with_core(
            crate::real_store::core().await,
            None,
            Some(crate::governance::signing::TokenSigner::from_secret_bytes(
                &SEED,
                crate::governance::signing::DEFAULT_KID,
            )),
        )
        .await
        .expect("gov constructs"),
    )
}

fn principal(id: &str, roles: &[&str]) -> Principal {
    Principal {
        id: id.to_string(),
        name: Some("Sam".into()),
        roles: roles.iter().map(|r| r.to_string()).collect(),
        ttl_secs: None,
    }
}

/// A binding's grant of the member sets `names` under the plane whose root term is `pools` (kind
/// `pool`, declared here as that plane's describe would): `allowed_pools`, its generated field.
fn pools_grant(names: &[&str]) -> BTreeMap<String, Vec<String>> {
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    BTreeMap::from([(
        "allowed_pools".to_string(),
        names.iter().map(|name| (*name).to_string()).collect(),
    )])
}

fn bindings(module: &str, role: &str, group: Option<&str>) -> RoleBindings {
    let mut inner = BTreeMap::new();
    inner.insert(
        role.to_string(),
        RoleBindingCfg {
            group: group.map(str::to_string),
            admin_scope: None,
            verbs: None,
            plane_grants: Default::default(),
            allow_caller_credential: Vec::new(),
        },
    );
    let mut outer: RoleBindings = BTreeMap::new();
    outer.insert(module.to_string(), inner);
    outer
}

fn identified(module: &str, p: Principal) -> ChainVerdict {
    ChainVerdict::Identified {
        module: module.into(),
        principal: p,
        resolved: None,
        signed_authority: None,
    }
}

async fn self_rows(gov: &GovState, sub: &str) -> Vec<crate::governance::VirtualKey> {
    let group = format!("user:{sub}");
    gov.all_keys_async()
        .await
        .unwrap()
        .into_iter()
        .filter(|k| k.enabled && k.deleted_at.is_none() && k.group.as_deref() == Some(&group))
        .collect()
}

#[tokio::test]
async fn first_call_provisions_second_call_reuses_one_row() {
    let gov = gov().await;
    let (b1, t1) = gov
        .issue_self("sam", "corp", None, 5000, 1000)
        .await
        .unwrap();
    let (b2, t2) = gov
        .issue_self("sam", "corp", None, 6000, 2000)
        .await
        .unwrap();

    assert_eq!(
        b1.id, b2.id,
        "deterministic id: re-login reuses the same subject"
    );
    assert_eq!(
        self_rows(&gov, "sam").await.len(),
        1,
        "exactly one binding row after two logins"
    );

    assert!(gov.verify_token(&t1, 1000, None).is_some());
    assert!(gov.verify_token(&t2, 2000, None).is_some());
}

#[tokio::test]
async fn cap_not_tripped_n_logins_one_row() {
    let gov = gov().await;
    for i in 0..25u64 {
        gov.issue_self("sam", "corp", None, 100_000, 1000 + i)
            .await
            .unwrap();
    }
    assert_eq!(
        self_rows(&gov, "sam").await.len(),
        1,
        "N logins must never sprawl past the one idempotent binding row"
    );
}

#[tokio::test]
async fn refresh_invalidates_old_token() {
    let gov = gov().await;
    let (_b, old) = gov
        .issue_self("sam", "corp", None, 100_000, 1000)
        .await
        .unwrap();
    assert!(
        gov.verify_token(&old, 1000, None).is_some(),
        "old token valid before refresh"
    );

    let (_b2, fresh) = gov
        .refresh_self("sam", "corp", None, 100_000, 2000)
        .await
        .unwrap();

    assert!(
        gov.verify_token(&old, 2000, None).is_none(),
        "refresh must invalidate the prior token"
    );

    assert!(
        gov.verify_token(&fresh, 2000, None).is_some(),
        "fresh token valid"
    );
    assert_eq!(
        self_rows(&gov, "sam").await.len(),
        1,
        "still one live self key after refresh"
    );
}

#[test]
fn hmac_sig_token_rejected_bad_signature() {
    let signer = crate::governance::signing::TokenSigner::from_secret_bytes(
        &SEED,
        crate::governance::signing::DEFAULT_KID,
    );
    let verifier =
        crate::governance::signing::TokenVerifier::single(signer.kid(), signer.verifying_key());

    let tok = signer.mint("vk_deadbeef", 5000, Some("0"));
    let body = tok.strip_prefix("bbk_").unwrap();
    let (payload_b64, _sig_b64) = body.split_once('.').unwrap();

    let forged_sig = busbar_contract::crypto::hmac_sha512(&SEED, b"user:vk_deadbeef#0")
        .expect("a 32-byte HMAC key");
    use base64::Engine;
    let forged = format!(
        "bbk_{}.{}",
        payload_b64,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(forged_sig)
    );
    let err = verifier.verify(&forged, 1000, None).unwrap_err();
    assert_eq!(
        err,
        crate::governance::signing::VerifyError::BadSignature,
        "an HMAC in the signature slot is a forgery, rejected BadSignature"
    );
}

#[tokio::test]
async fn issued_token_verifies_through_the_unchanged_path() {
    let gov = gov().await;
    let (binding, token) = gov
        .issue_self("sam", "corp", None, 5000, 1000)
        .await
        .unwrap();
    let resolved = gov
        .verify_token(&token, 1000, None)
        .expect("standard token verifies");
    assert_eq!(resolved.id, binding.id);
    assert_eq!(resolved.group.as_deref(), Some("user:sam"));
}

#[tokio::test]
async fn re_login_updates_allowed_pools_when_they_change() {
    use busbar_contract::records::ScopeRef;
    // Core's member set table is the plane's whose root term is `pools` (kind `pool`).
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    let gov = gov().await;
    let (b1, _t1) = gov
        .issue_self("sam", "corp", Some(vec!["poolA".into()]), 5000, 1000)
        .await
        .unwrap();
    assert_eq!(b1.allowed_scopes, Some(vec![ScopeRef::of("pool", "poolA")]));

    let (b2, _t2) = gov
        .issue_self("sam", "corp", Some(vec!["poolB".into()]), 6000, 2000)
        .await
        .unwrap();
    assert_eq!(
        b2.id, b1.id,
        "still exactly ONE binding (same deterministic id)"
    );
    assert_eq!(
        b2.allowed_scopes,
        Some(vec![ScopeRef::of("pool", "poolB")]),
        "a changed allowed_pools must take effect on re-login, not keep the stale set"
    );
}

#[tokio::test]
async fn concurrent_issue_self_yields_one_binding() {
    let gov = gov().await;
    let mut handles = vec![];
    for i in 0..8u64 {
        let g = gov.clone();
        handles.push(tokio::spawn(async move {
            g.issue_self("sam", "corp", Some(vec!["p".into()]), 5000, 1000 + i)
                .await
                .unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(
        self_rows(&gov, "sam").await.len(),
        1,
        "concurrent self-logins for one sub must leave exactly one binding"
    );
}

struct RefreshOverlapStore {
    inner: Arc<dyn PersistenceBackend>,
    next_put: std::sync::Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
}
impl PersistenceBackend for RefreshOverlapStore {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        self.inner.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        self.inner.scan(request)
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        Box::pin(async move {
            let key_write = candidate
                .candidate()
                .mutations
                .iter()
                .any(|mutation| match mutation {
                    busbar_contract::persistence::Mutation::Put { address, .. } => {
                        address.namespace == crate::governance::persistence::identity::NAMESPACE.0
                            && address.key.first() == Some(&b'K')
                    }
                    _ => false,
                });
            let pause = if key_write {
                self.next_put.lock().unwrap().take()
            } else {
                None
            };
            if let Some((entered, release)) = pause {
                let _ = entered.send(());
                tokio::time::timeout(Duration::from_secs(10), release)
                    .await
                    .map_err(|_| Failure::Refused)?
                    .map_err(|_| Failure::Refused)?;
            }
            self.inner.commit(candidate, key).await
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_login_or_refresh_overlapping_refresh_uses_the_surviving_binding() {
    fn issued(
        answer: Result<super::super::self_keys::IssuedKey, ExchangeError>,
    ) -> busbar_contract::redacted::Secret<String> {
        answer
            .expect("the admitted identity must receive an actual Store key")
            .secret
    }

    for contender_refresh in [false, true] {
        let store = Arc::new(RefreshOverlapStore {
            inner: crate::real_store::native_backend().await,
            next_put: std::sync::Mutex::new(None),
        });
        let core = crate::real_store::core_over(store.clone()).await;
        let gov = Arc::new(
            GovState::new_with_core(
                core.clone(),
                None,
                Some(crate::governance::signing::TokenSigner::from_secret_bytes(
                    &SEED,
                    crate::governance::signing::DEFAULT_KID,
                )),
            )
            .await
            .unwrap(),
        );

        let mint_now = busbar_kernel::store::now();
        let original = issued(
            mint_provisioned_self_key(
                gov.clone(),
                crate::governance::SelfMintOp::Issue,
                &principal("sam", &["eng"]),
                "corp",
                None,
                mint_now.saturating_add(3600),
                mint_now,
            )
            .await,
        );
        let now = busbar_kernel::store::now();
        let original_id = gov
            .verify_token(original.expose(&crate::seal::lend()), now, None)
            .expect("the initial token verifies")
            .id
            .clone();

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *store.next_put.lock().unwrap() = Some((entered_tx, release_rx));
        let first_gov = gov.clone();
        let first = tokio::spawn(async move {
            mint_provisioned_self_key(
                first_gov,
                crate::governance::SelfMintOp::Refresh,
                &principal("sam", &["eng"]),
                "corp",
                None,
                mint_now.saturating_add(3600),
                mint_now,
            )
            .await
        });
        if !matches!(
            tokio::time::timeout(Duration::from_secs(5), entered_rx).await,
            Ok(Ok(()))
        ) {
            let _ = release_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(10), first).await;
            panic!("refresh did not reach the real store write");
        }

        let waiting = gov.observe_identity_mutation_wait();
        let next_gov = gov.clone();
        let contender = tokio::spawn(async move {
            mint_provisioned_self_key(
                next_gov,
                if contender_refresh {
                    crate::governance::SelfMintOp::Refresh
                } else {
                    crate::governance::SelfMintOp::Issue
                },
                &principal("sam", &["eng"]),
                "corp",
                None,
                mint_now.saturating_add(3600),
                mint_now,
            )
            .await
        });
        let contended = tokio::time::timeout(Duration::from_secs(5), async {
            while !waiting.load(std::sync::atomic::Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .is_ok();

        let other_gov = gov.clone();
        let mut other = tokio::spawn(async move {
            mint_provisioned_self_key(
                other_gov,
                crate::governance::SelfMintOp::Issue,
                &principal("other", &["eng"]),
                "corp",
                None,
                mint_now.saturating_add(3600),
                mint_now,
            )
            .await
        });
        let other_progress = tokio::time::timeout(Duration::from_secs(2), &mut other).await;
        let other_completed_while_parked = other_progress.is_ok();
        let completed_while_parked = contender.is_finished();

        let _ = release_tx.send(());
        let first = tokio::time::timeout(Duration::from_secs(10), first)
            .await
            .expect("the released first actual mint completes");
        let contender = tokio::time::timeout(Duration::from_secs(10), contender)
            .await
            .expect("the released contender actual mint completes");
        let other = match other_progress {
            Ok(answer) => answer,
            Err(_) => tokio::time::timeout(Duration::from_secs(10), other)
                .await
                .expect("the other actual mint completes after release"),
        };
        assert!(
            contended,
            "the overlapping caller must reach the subject's contended wait while refresh is parked"
        );
        assert!(
            other_completed_while_parked,
            "another subject progresses while this refresh is parked"
        );
        let other = issued(other.unwrap());
        let first = issued(first.unwrap());
        let contender = issued(contender.unwrap());
        assert!(
            !completed_while_parked,
            "the same subject must wait for its refresh transfer"
        );

        let now = busbar_kernel::store::now();
        assert!(gov
            .verify_token(original.expose(&crate::seal::lend()), now, None)
            .is_none());
        let surviving = gov
            .verify_token(contender.expose(&crate::seal::lend()), now, None)
            .expect("the overlapping caller receives the surviving token");
        assert_ne!(surviving.id, original_id);
        let first_live = gov.verify_token(first.expose(&crate::seal::lend()), now, None);
        if contender_refresh {
            assert!(
                first_live.is_none(),
                "the second refresh invalidates the first refresh's token"
            );
        } else {
            assert_eq!(
                first_live.expect("a login reuses the refreshed binding").id,
                surviving.id
            );
        }
        assert!(gov
            .verify_token(other.expose(&crate::seal::lend()), now, None)
            .is_some());
        let live = self_rows(&gov, "sam").await;
        assert_eq!(live.len(), 1, "overlap leaves one live self binding");
        assert_eq!(live[0].id, surviving.id);
        let old = core
            .identity()
            .get_key(&original_id)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !old.enabled && old.deleted_at.is_some(),
            "the original binding stays tombstoned"
        );
    }
}

const SELF_TTL: u64 = crate::governance::mint_policy::DEFAULT_KEY_TTL_SECS;

#[test]
fn the_block_ttl_ceiling_clamps_the_self_serve_key() {
    let rb = bindings("test-idp-double", "eng", Some("team"));
    let v = identified("test-idp-double", principal("sam", &["eng"]));
    let policy = crate::governance::mint_policy::MintPolicy {
        block_max_ttl_secs: Some(3_600),
        ..Default::default()
    };
    let mint = admit_self_mint(&v, &rb, &policy, SELF_TTL).expect("admitted, clamped");
    assert_eq!(mint.ttl, Duration::from_secs(3_600));
    assert_eq!(mint.principal.id, "sam");
    assert_eq!(mint.team, "team");
}

#[test]
fn a_role_ttl_ceiling_clamps_the_self_serve_key() {
    let rb = bindings("test-idp-double", "eng", Some("team"));
    let v = identified("test-idp-double", principal("sam", &["eng"]));
    let mut policy = crate::governance::mint_policy::MintPolicy {
        block_max_ttl_secs: Some(86_400),
        ..Default::default()
    };
    policy.ceilings.insert(
        "eng".to_string(),
        crate::governance::mint_policy::RoleCeiling {
            max_ttl_secs: Some(600),
            ..Default::default()
        },
    );
    let mint = admit_self_mint(&v, &rb, &policy, SELF_TTL).expect("admitted, clamped");
    assert_eq!(mint.ttl, Duration::from_secs(600));
}

#[test]
fn a_role_pool_ceiling_refuses_a_self_serve_key_over_it() {
    let rb = bindings("test-idp-double", "eng", Some("team"));
    let v = identified("test-idp-double", principal("sam", &["eng"]));
    let mut policy = crate::governance::mint_policy::MintPolicy::default();
    policy.ceilings.insert(
        "eng".to_string(),
        crate::governance::mint_policy::RoleCeiling {
            grants: pools_grant(&["pool-a"]),
            ..Default::default()
        },
    );
    assert!(matches!(
        admit_self_mint(&v, &rb, &policy, SELF_TTL),
        Err(ExchangeError::OverCeiling(_))
    ));
}

#[test]
fn no_policy_mints_at_the_self_serve_default_and_self_mint_off_still_refuses() {
    let rb = bindings("test-idp-double", "eng", Some("team"));
    let v = identified("test-idp-double", principal("sam", &["eng"]));
    let open = crate::governance::mint_policy::MintPolicy::default();
    let mint = admit_self_mint(&v, &rb, &open, SELF_TTL).expect("no ceiling");
    assert_eq!(mint.ttl, Duration::from_secs(SELF_TTL));
    assert_eq!(mint.granted_scopes, None);
    let off = crate::governance::mint_policy::MintPolicy {
        self_mint: Some(false),
        block_max_ttl_secs: Some(3_600),
        ..Default::default()
    };
    assert!(matches!(
        admit_self_mint(&v, &rb, &off, SELF_TTL),
        Err(ExchangeError::SelfMintDisabled)
    ));
}

#[test]
fn self_mint_checks_its_recorded_mode_against_block_and_role_lists() {
    use crate::governance::mint_policy::{MintPolicy, RoleCeiling};
    use crate::governance::SELF_KEY_BINDING_MODE;

    let rb = bindings("test-idp-double", "eng", Some("team"));
    let verdict = identified("test-idp-double", principal("sam", &["eng"]));
    let user = SELF_KEY_BINDING_MODE;
    let time = crate::governance::SELF_KEY_BINDING_MODE_APP;
    for (block, role, allowed) in [
        (None, None, true),
        (Some(vec![user]), None, true),
        (None, Some(vec![user]), true),
        (Some(vec![user, time]), Some(vec![user]), true),
        (Some(vec![time]), None, false),
        (Some(vec![]), None, false),
        (None, Some(vec![time]), false),
        (None, Some(vec![]), false),
        (Some(vec![user, time]), Some(vec![time]), false),
        (Some(vec![time]), Some(vec![user]), false),
        (Some(vec![]), Some(vec![user]), false),
    ] {
        let mut policy = MintPolicy {
            block_binding_modes: block.map(|modes| modes.into_iter().map(str::to_string).collect()),
            ..Default::default()
        };
        if let Some(modes) = role {
            policy.ceilings.insert(
                "eng".into(),
                RoleCeiling {
                    binding_modes: Some(modes.into_iter().map(str::to_string).collect()),
                    ..Default::default()
                },
            );
        }
        match admit_self_mint(&verdict, &rb, &policy, SELF_TTL) {
            Ok(mint) => {
                assert!(allowed, "{policy:?}");
                assert_eq!(mint.principal.id, "sam");
                assert_eq!(mint.team, "team");
                assert_eq!(mint.granted_scopes, None);
                assert_eq!(mint.ttl, Duration::from_secs(SELF_TTL));
            }
            Err(ExchangeError::OverCeiling(message)) => {
                assert!(!allowed, "{policy:?}: {message}");
                assert!(message.contains(SELF_KEY_BINDING_MODE), "{message}");
            }
            Err(other) => panic!("unexpected admission error: {other:?}"),
        }
    }
}

#[test]
fn self_mint_unions_held_role_modes_then_narrows_by_the_block() {
    use crate::governance::mint_policy::{MintPolicy, RoleCeiling};
    use crate::governance::{SELF_KEY_BINDING_MODE, SELF_KEY_BINDING_MODE_APP};

    let rb = bindings("test-idp-double", "eng", Some("team"));
    let verdict = identified("test-idp-double", principal("sam", &["eng", "ops"]));
    for second_role_modes in [Some(vec![SELF_KEY_BINDING_MODE.to_string()]), None] {
        let mut policy = MintPolicy::default();
        for (role, modes) in [
            ("eng", Some(vec![SELF_KEY_BINDING_MODE_APP.to_string()])),
            ("ops", second_role_modes),
        ] {
            policy.ceilings.insert(
                role.into(),
                RoleCeiling {
                    binding_modes: modes,
                    ..Default::default()
                },
            );
        }
        assert!(admit_self_mint(&verdict, &rb, &policy, SELF_TTL).is_ok());
        policy.block_binding_modes = Some(vec![SELF_KEY_BINDING_MODE_APP.to_string()]);
        assert!(matches!(
            admit_self_mint(&verdict, &rb, &policy, SELF_TTL),
            Err(ExchangeError::OverCeiling(_))
        ));
    }
}

#[test]
fn self_mint_mode_refusal_preserves_identity_and_disabled_policy_errors() {
    use crate::governance::mint_policy::MintPolicy;

    let rb = bindings("test-idp-double", "eng", Some("team"));
    let mut policy = MintPolicy {
        block_binding_modes: Some(Vec::new()),
        ..Default::default()
    };
    for verdict in [ChainVerdict::Open, ChainVerdict::Denied] {
        assert!(matches!(
            admit_self_mint(&verdict, &rb, &policy, SELF_TTL),
            Err(ExchangeError::Unauthorized)
        ));
    }
    let verdict = identified("test-idp-double", principal("sam", &["eng"]));
    policy.self_mint = Some(false);
    assert!(matches!(
        admit_self_mint(&verdict, &rb, &policy, SELF_TTL),
        Err(ExchangeError::SelfMintDisabled)
    ));
}

#[test]
fn identity_from_principal_not_body() {
    let rb = bindings("test-idp-double", "eng", Some("team"));
    let v = identified("test-idp-double", principal("sam", &["eng"]));
    let (p, team, _pools) = resolve_exchange(&v, &rb, None).expect("bound principal admitted");
    assert_eq!(
        p.id, "sam",
        "self-scope comes from the verified principal, never a body"
    );
    assert_eq!(
        team, "team",
        "the bound team is threaded out for provisioning"
    );
}

#[test]
fn rejects_static_key_400() {
    let rb = bindings("test-idp-double", "eng", Some("team"));

    let key = Arc::new(crate::governance::VirtualKey {
        id: "vk_static".into(),
        generation_hash: "binding:vk_static:0".into(),
        name: "k".into(),
        allowed_scopes: None,
        enabled: true,
        created_at: 0,
        group: None,
        labels: BTreeMap::new(),
        expires_at: None,
        deleted_at: None,
        revision: 0,
        ..Default::default()
    });
    let v = ChainVerdict::Identified {
        module: "test-idp-double".into(),
        principal: principal("sam", &["eng"]),
        resolved: Some(key),
        signed_authority: None,
    };
    assert_eq!(
        resolve_exchange(&v, &rb, None).unwrap_err(),
        ExchangeError::StaticKeyPresented
    );
}

#[test]
fn open_and_denied_are_unauthorized() {
    let rb = bindings("test-idp-double", "eng", Some("team"));
    assert_eq!(
        resolve_exchange(&ChainVerdict::Open, &rb, None).unwrap_err(),
        ExchangeError::Unauthorized
    );
    assert_eq!(
        resolve_exchange(&ChainVerdict::Denied, &rb, None).unwrap_err(),
        ExchangeError::Unauthorized
    );
}

#[test]
fn unbound_role_is_403() {
    let rb = bindings("test-idp-double", "eng", Some("team"));
    let v = identified("test-idp-double", principal("sam", &["other"]));
    assert_eq!(
        resolve_exchange(&v, &rb, None).unwrap_err(),
        ExchangeError::Unbound
    );
}

#[test]
fn bound_role_without_group_is_403() {
    let rb = bindings("test-idp-double", "eng", None);
    let v = identified("test-idp-double", principal("sam", &["eng"]));
    assert_eq!(
        resolve_exchange(&v, &rb, None).unwrap_err(),
        ExchangeError::Unbound
    );
}

#[test]
fn later_role_group_used_when_earlier_role_bound_but_groupless() {
    let mut inner = BTreeMap::new();
    inner.insert(
        "A".to_string(),
        RoleBindingCfg {
            group: None,
            admin_scope: None,
            verbs: None,
            plane_grants: pools_grant(&["pool-a"]),
            allow_caller_credential: Vec::new(),
        },
    );
    inner.insert(
        "B".to_string(),
        RoleBindingCfg {
            group: Some("x".to_string()),
            admin_scope: None,
            verbs: None,
            plane_grants: pools_grant(&["pool-b"]),
            allow_caller_credential: Vec::new(),
        },
    );
    let mut rb: RoleBindings = BTreeMap::new();
    rb.insert("test-idp-double".to_string(), inner);

    let v = identified("test-idp-double", principal("sam", &["A", "B"]));
    let (_p, team, pools) = resolve_exchange(&v, &rb, None)
        .expect("a later granting role's group must admit the principal, not Unbound");
    assert_eq!(team, "x", "resolves to role B's group, not Unbound");
    let pools = pools.expect("neither granting binding omits allowed_pools");
    assert_eq!(
        pools.len(),
        2,
        "pools must be the union across ALL granting bindings: {pools:?}"
    );
    assert!(
        pools.contains(&busbar_contract::records::ScopeRef::of("pool", "pool-a")),
        "role A's pool must be in the union: {pools:?}"
    );
    assert!(
        pools.contains(&busbar_contract::records::ScopeRef::of("pool", "pool-b")),
        "role B's pool must be in the union: {pools:?}"
    );
}

#[test]
fn omitted_pools_on_any_granting_binding_widens_union_to_all_pools() {
    let mut inner = BTreeMap::new();
    inner.insert(
        "A".to_string(),
        RoleBindingCfg {
            group: None,
            admin_scope: None,
            verbs: None,
            plane_grants: Default::default(),
            allow_caller_credential: Vec::new(),
        },
    );
    inner.insert(
        "B".to_string(),
        RoleBindingCfg {
            group: Some("x".to_string()),
            admin_scope: None,
            verbs: None,
            plane_grants: pools_grant(&["pool-b"]),
            allow_caller_credential: Vec::new(),
        },
    );
    let mut rb: RoleBindings = BTreeMap::new();
    rb.insert("test-idp-double".to_string(), inner);

    let v = identified("test-idp-double", principal("sam", &["A", "B"]));
    let (_p, team, pools) = resolve_exchange(&v, &rb, None).expect("both roles grant");
    assert_eq!(team, "x");
    assert_eq!(
        pools, None,
        "an omitted allowed_pools on ANY granting binding widens the union to ALL pools"
    );
}

#[test]
fn sub_sanitization_refused() {
    let rb = bindings("test-idp-double", "eng", Some("team"));

    for bad in ["a/b", "vk_evil", "group:x", "user:x", "", "a\tb", "a\nb"] {
        let v = identified("test-idp-double", principal(bad, &["eng"]));
        assert_eq!(
            resolve_exchange(&v, &rb, None).unwrap_err(),
            ExchangeError::BadSubject,
            "unsafe subject {bad:?} must be refused"
        );
    }

    for ok in ["sam", "test-idp-double:alice", "test-external-idp:torvalds"] {
        let v = identified("test-idp-double", principal(ok, &["eng"]));
        assert!(
            resolve_exchange(&v, &rb, None).is_ok(),
            "legitimate subject {ok:?} must be admitted"
        );
    }
}

#[tokio::test]
async fn resolve_then_issue_via_real_seam() {
    let gov = gov().await;

    let mint_now = busbar_kernel::store::now();
    let rb = bindings("test-idp-double", "eng", Some("team"));
    let v = identified("test-idp-double", principal("sam", &["eng"]));
    let (p, team, pools) = resolve_exchange(&v, &rb, None).unwrap();
    assert_eq!(team, "team");
    let issued = mint_provisioned_self_key(
        gov.clone(),
        crate::governance::SelfMintOp::Issue,
        p,
        "corp",
        pools.as_deref(),
        mint_now.saturating_add(3600),
        mint_now,
    )
    .await
    .unwrap();
    assert!(issued
        .secret
        .expose(&crate::seal::lend())
        .starts_with("bbk_"));
    assert_eq!(issued.group, "user:sam");

    let now = busbar_kernel::store::now();
    assert!(gov
        .verify_token(issued.secret.expose(&crate::seal::lend()), now, None)
        .is_some());
}

#[tokio::test]
async fn module_namespaced_sub_is_admitted_and_grouped_under_user() {
    let gov = gov().await;

    let mint_now = busbar_kernel::store::now();
    let rb = bindings("test-idp-double", "eng", Some("team"));
    let v = identified(
        "test-idp-double",
        principal("test-idp-double:alice", &["eng"]),
    );
    let (p, team, pools) = resolve_exchange(&v, &rb, None)
        .expect("a module-namespaced subject is legitimate + verified");
    assert_eq!(team, "team");
    let issued = mint_provisioned_self_key(
        gov.clone(),
        crate::governance::SelfMintOp::Issue,
        p,
        "corp",
        pools.as_deref(),
        mint_now.saturating_add(3600),
        mint_now,
    )
    .await
    .unwrap();
    assert_eq!(
        issued.group, "user:test-idp-double:alice",
        "the whole sub lives inside the user: namespace"
    );
    assert!(gov
        .verify_token(
            issued.secret.expose(&crate::seal::lend()),
            busbar_kernel::store::now(),
            None
        )
        .is_some());
}

async fn row(gov: &GovState, id: &str) -> crate::governance::VirtualKey {
    gov.core_store()
        .unwrap()
        .identity()
        .get_key(id)
        .await
        .unwrap()
        .expect("the row exists")
}

/// Every non-tombstoned self-serve row of `sub`, enabled or not, in whatever group an admin put it.
async fn subject_rows(gov: &GovState, sub: &str) -> Vec<crate::governance::VirtualKey> {
    gov.all_keys_async()
        .await
        .unwrap()
        .into_iter()
        .filter(|k| k.deleted_at.is_none() && k.idp_subject.as_deref() == Some(sub))
        .collect()
}

async fn login(
    gov: &Arc<GovState>,
    who: &Principal,
    provider: &str,
    op: SelfMintOp,
) -> Result<super::super::self_keys::IssuedKey, ExchangeError> {
    let now = busbar_kernel::store::now();
    mint_provisioned_self_key(gov.clone(), op, who, provider, None, now + 3600, now).await
}

fn live(gov: &GovState, token: &super::super::self_keys::IssuedKey) -> bool {
    gov.verify_token(
        token.secret.expose(&crate::seal::lend()),
        busbar_kernel::store::now(),
        None,
    )
    .is_some()
}

#[tokio::test]
async fn an_admin_disable_is_not_undone_by_the_next_login() {
    let gov = gov().await;
    let alice = principal("alpha:alice", &["eng"]);

    let t0 = login(&gov, &alice, "corp", SelfMintOp::Issue)
        .await
        .expect("first login issues");
    assert!(live(&gov, &t0));

    gov.update_key_outcome_async(&t0.key_id, Some(false), None)
        .await
        .unwrap()
        .expect("the key exists");
    let before = subject_rows(&gov, "alpha:alice").await;

    assert_eq!(
        login(&gov, &alice, "corp", SelfMintOp::Issue)
            .await
            .map(|k| k.key_id),
        Err(ExchangeError::Held(SelfMintRefusal::Disabled)),
        "a login while the key is disabled is refused, not re-enabled"
    );
    assert_eq!(
        login(&gov, &alice, "corp", SelfMintOp::Refresh)
            .await
            .map(|k| k.key_id),
        Err(ExchangeError::Held(SelfMintRefusal::Disabled)),
        "a refresh while the key is disabled is refused too"
    );
    assert!(
        !row(&gov, &t0.key_id).await.enabled,
        "the admin's disable still stands"
    );
    assert!(
        !live(&gov, &t0),
        "the pre-disable token must NOT come back to life"
    );
    assert_eq!(
        subject_rows(&gov, "alpha:alice").await,
        before,
        "no fresh key was minted beside the disabled one"
    );
}

#[tokio::test]
async fn a_disable_at_a_skipped_epoch_mints_no_sibling() {
    let gov = gov().await;
    let alice = principal("alpha:alice", &["eng"]);
    login(&gov, &alice, "corp", SelfMintOp::Issue)
        .await
        .unwrap();
    let mut current = None;
    for _ in 0..3 {
        current = Some(
            login(&gov, &alice, "corp", SelfMintOp::Refresh)
                .await
                .unwrap(),
        );
    }
    let current = current.unwrap();
    gov.update_key_outcome_async(&current.key_id, Some(false), None)
        .await
        .unwrap()
        .expect("the live key exists");

    assert_eq!(
        login(&gov, &alice, "corp", SelfMintOp::Issue)
            .await
            .map(|k| k.key_id),
        Err(ExchangeError::Held(SelfMintRefusal::Disabled)),
        "a disable at an epoch the probe skips is not routed around"
    );
    let rows = subject_rows(&gov, "alpha:alice").await;
    assert_eq!(
        rows.iter().map(|k| k.id.as_str()).collect::<Vec<_>>(),
        vec![current.key_id.as_str()],
        "still exactly the one disabled key: {rows:?}"
    );
}

#[tokio::test]
async fn a_revoked_self_key_is_refused_403_not_500() {
    for refreshes in [0usize, 3] {
        let gov = gov().await;
        let alice = principal("alpha:alice", &["eng"]);
        let mut current = login(&gov, &alice, "corp", SelfMintOp::Issue)
            .await
            .unwrap();
        for _ in 0..refreshes {
            current = login(&gov, &alice, "corp", SelfMintOp::Refresh)
                .await
                .unwrap();
        }
        gov.revoke_async(&current.key_id, "operator revoked")
            .await
            .unwrap();
        for op in [SelfMintOp::Issue, SelfMintOp::Refresh] {
            assert_eq!(
                login(&gov, &alice, "corp", op).await.map(|k| k.key_id),
                Err(ExchangeError::Held(SelfMintRefusal::Revoked)),
                "after {refreshes} refreshes, {op:?} on a revoked key is a coded 403, never a 500 \
                 or a fresh sibling key"
            );
        }
        let rows = subject_rows(&gov, "alpha:alice").await;
        assert_eq!(
            rows.iter().map(|k| k.id.as_str()).collect::<Vec<_>>(),
            vec![current.key_id.as_str()],
            "no sibling key was minted beside the revoked one: {rows:?}"
        );
    }
}

#[tokio::test]
async fn a_revoked_self_key_is_never_re_enabled_and_delete_resets() {
    let gov = gov().await;
    let alice = principal("alpha:alice", &["eng"]);
    let t0 = login(&gov, &alice, "corp", SelfMintOp::Issue)
        .await
        .unwrap();
    gov.revoke_async(&t0.key_id, "operator revoked")
        .await
        .unwrap();

    assert!(
        matches!(
            gov.update_key_outcome_async(&t0.key_id, Some(true), None)
                .await,
            Err(crate::governance::KeyMutationError::Revoked { ref key_id }) if *key_id == t0.key_id
        ),
        "an admin PATCH {{enabled:true}} on a revoked key is refused"
    );
    assert!(
        !row(&gov, &t0.key_id).await.enabled,
        "the revoked key stays disabled"
    );
    for op in [SelfMintOp::Issue, SelfMintOp::Refresh, SelfMintOp::Issue] {
        assert_eq!(
            login(&gov, &alice, "corp", op).await.map(|k| k.key_id),
            Err(ExchangeError::Held(SelfMintRefusal::Revoked)),
            "{op:?}: revoked is terminal"
        );
    }
    assert!(!live(&gov, &t0), "the revoked token never verifies again");

    // The admin's DELETE is the reset: tombstone, then the next login mints a NEW key.
    gov.delete_key(&t0.key_id).await.unwrap();
    let fresh = login(&gov, &alice, "corp", SelfMintOp::Issue)
        .await
        .expect("a login after the admin's delete mints a fresh key");
    assert_ne!(fresh.key_id, t0.key_id, "a new id, never the revoked one");
    assert!(live(&gov, &fresh));
    assert!(
        !live(&gov, &t0),
        "the revoked-then-deleted key's token never verifies again"
    );
    assert!(
        gov.update_key_outcome_async(&t0.key_id, Some(true), None)
            .await
            .unwrap()
            .is_none(),
        "the tombstone cannot be re-enabled either"
    );
    assert!(!live(&gov, &t0));
}

#[tokio::test]
async fn an_admin_re_enable_lets_the_next_login_reshow_the_same_key() {
    let gov = gov().await;
    let alice = principal("alpha:alice", &["eng"]);
    let t0 = login(&gov, &alice, "corp", SelfMintOp::Issue)
        .await
        .unwrap();
    gov.update_key_outcome_async(&t0.key_id, Some(false), None)
        .await
        .unwrap()
        .unwrap();
    gov.update_key_outcome_async(&t0.key_id, Some(true), None)
        .await
        .unwrap()
        .expect("an admin re-enables a disabled (not revoked) key");
    let again = login(&gov, &alice, "corp", SelfMintOp::Issue)
        .await
        .expect("the admin cleared the hold");
    assert_eq!(again.key_id, t0.key_id, "the same key is re-shown");
    assert!(live(&gov, &t0), "the admin chose to revive its tokens");
}

#[tokio::test]
async fn an_admin_regroup_is_kept_across_login_and_refresh() {
    let gov = gov().await;
    let alice = principal("alpha:alice", &["eng"]);
    let t0 = login(&gov, &alice, "corp", SelfMintOp::Issue)
        .await
        .unwrap();
    gov.update_key_outcome_async(&t0.key_id, None, Some(Some("quarantine".into())))
        .await
        .unwrap()
        .unwrap();

    let again = login(&gov, &alice, "corp", SelfMintOp::Issue)
        .await
        .expect("a regrouped key still logs in");
    assert_eq!(again.key_id, t0.key_id, "the same key, not a second one");
    assert_eq!(again.group, "quarantine");
    assert_eq!(
        row(&gov, &t0.key_id).await.group.as_deref(),
        Some("quarantine"),
        "the login did not move the key back to user:<sub>"
    );

    let refreshed = login(&gov, &alice, "corp", SelfMintOp::Refresh)
        .await
        .expect("a regrouped key refreshes");
    assert_ne!(refreshed.key_id, t0.key_id);
    assert_eq!(
        row(&gov, &refreshed.key_id).await.group.as_deref(),
        Some("quarantine"),
        "the refresh carries the admin's group"
    );
    let rows = subject_rows(&gov, "alpha:alice").await;
    assert_eq!(
        rows.iter()
            .filter(|k| k.enabled)
            .map(|k| k.id.as_str())
            .collect::<Vec<_>>(),
        vec![refreshed.key_id.as_str()],
        "one live key for the subject: {rows:?}"
    );
}

#[tokio::test]
async fn a_disable_racing_a_login_is_a_403_not_a_500() {
    let gov = gov().await;
    let alice = principal("alpha:alice", &["eng"]);
    let t0 = login(&gov, &alice, "corp", SelfMintOp::Issue)
        .await
        .unwrap();

    let waiting = gov.observe_identity_mutation_wait();
    let claim = gov.identity_key_guard(&t0.key_id).await;
    let racer = {
        let gov = gov.clone();
        let alice = alice.clone();
        tokio::spawn(async move { login(&gov, &alice, "corp", SelfMintOp::Issue).await })
    };
    while !waiting.load(std::sync::atomic::Ordering::Acquire) {
        tokio::task::yield_now().await;
    }
    gov.update_key_outcome_claimed_async(&t0.key_id, Some(false), None, &claim)
        .await
        .unwrap()
        .unwrap();
    drop(claim);
    assert_eq!(
        racer.await.unwrap().map(|k| k.key_id),
        Err(ExchangeError::Held(SelfMintRefusal::Disabled)),
        "a disable landing while the login waits is the same coded 403"
    );
}

#[tokio::test]
async fn a_held_refusal_is_audited() {
    crate::audit::auditlog::ensure_global_audit_stream_registered().await;
    let gov = gov().await;
    let sub = format!("alpha:audited-{}", busbar_kernel::door::op_id().counter());
    let who = principal(&sub, &["eng"]);
    let t0 = login(&gov, &who, "corp", SelfMintOp::Issue).await.unwrap();
    gov.update_key_outcome_async(&t0.key_id, Some(false), None)
        .await
        .unwrap()
        .unwrap();
    assert!(login(&gov, &who, "corp", SelfMintOp::Issue).await.is_err());
    crate::audit::auditlog::flush_pending()
        .await
        .expect("the refusal's audit record is confirmed");
    let resource = format!("key:{}#disabled", t0.key_id);
    let sealed = crate::audit::auditlog::AUDIT_LOG.list_filtered(
        0,
        usize::MAX,
        Some("self_serve.mint"),
        Some(&resource),
    );
    assert_eq!(
        sealed.len(),
        1,
        "one admin-log record per refusal: {sealed:?}"
    );
    assert_eq!(sealed[0].outcome, "rejected");
    assert_eq!(sealed[0].principal, sub, "attributed to the subject");
}

#[tokio::test]
async fn a_self_serve_key_carries_empty_labels_as_1_5_5_wrote_it() {
    let gov = gov().await;

    let mint_now = busbar_kernel::store::now();
    let alice = principal("alpha:alice", &["eng"]);
    let ttl = Duration::from_secs(3600);

    let issued = mint_provisioned_self_key(
        gov.clone(),
        crate::governance::SelfMintOp::Issue,
        &alice,
        "corp",
        None,
        mint_now.saturating_add(ttl.as_secs()),
        mint_now,
    )
    .await
    .expect("issues");
    let first = row(&gov, &issued.key_id).await;
    assert!(first.labels.is_empty(), "issue: {:?}", first.labels);
    assert_eq!(first.idp_provider.as_deref(), Some("corp"));

    let again = mint_provisioned_self_key(
        gov.clone(),
        crate::governance::SelfMintOp::Issue,
        &alice,
        "corp",
        None,
        mint_now.saturating_add(ttl.as_secs()),
        mint_now,
    )
    .await
    .expect("re-issues");
    assert!(row(&gov, &again.key_id).await.labels.is_empty(), "re-issue");

    let rotated = mint_provisioned_self_key(
        gov.clone(),
        crate::governance::SelfMintOp::Refresh,
        &alice,
        "corp",
        None,
        mint_now.saturating_add(ttl.as_secs()),
        mint_now,
    )
    .await
    .expect("refreshes");
    let rotated_row = row(&gov, &rotated.key_id).await;
    assert!(
        rotated_row.labels.is_empty(),
        "refresh: {:?}",
        rotated_row.labels
    );
    assert_eq!(rotated_row.idp_provider.as_deref(), Some("corp"));
}

#[tokio::test]
async fn a_second_provider_asserting_the_same_subject_is_refused() {
    let gov = gov().await;

    let mint_now = busbar_kernel::store::now();

    let alice = principal("alpha:alice", &["eng"]);
    let ttl = Duration::from_secs(3600);

    let issued = mint_provisioned_self_key(
        gov.clone(),
        crate::governance::SelfMintOp::Issue,
        &alice,
        "corp",
        None,
        mint_now.saturating_add(ttl.as_secs()),
        mint_now,
    )
    .await
    .expect("corp issues");
    let before = row(&gov, &issued.key_id).await;
    assert_eq!(
        before.idp_provider.as_deref(),
        Some("corp"),
        "the binding records its minting provider"
    );

    assert_eq!(
        mint_provisioned_self_key(
            gov.clone(),
            crate::governance::SelfMintOp::Issue,
            &alice,
            "partner",
            None,
            mint_now.saturating_add(ttl.as_secs()),
            mint_now
        )
        .await
        .unwrap_err(),
        ExchangeError::Held(SelfMintRefusal::OtherProvider),
        "another provider asserting the subject is refused"
    );
    assert_eq!(
        mint_provisioned_self_key(
            gov.clone(),
            crate::governance::SelfMintOp::Refresh,
            &alice,
            "partner",
            None,
            mint_now.saturating_add(ttl.as_secs()),
            mint_now
        )
        .await
        .unwrap_err(),
        ExchangeError::Held(SelfMintRefusal::OtherProvider),
        "and cannot refresh corp's key away"
    );

    let after = row(&gov, &issued.key_id).await;
    assert!(after.enabled && after.deleted_at.is_none());
    assert_eq!(
        after.generation_hash, before.generation_hash,
        "corp's key is untouched"
    );
    let now = busbar_kernel::store::now();
    assert!(gov
        .verify_token(issued.secret.expose(&crate::seal::lend()), now, None)
        .is_some());
    let again = mint_provisioned_self_key(
        gov.clone(),
        crate::governance::SelfMintOp::Issue,
        &alice,
        "corp",
        None,
        mint_now.saturating_add(ttl.as_secs()),
        mint_now,
    )
    .await
    .expect("corp still logs in");
    assert_eq!(again.key_id, issued.key_id);
}

#[tokio::test]
async fn a_legacy_self_serve_binding_adopts_the_first_provider_that_logs_in() {
    let gov = gov().await;

    let mint_now = busbar_kernel::store::now();

    let alice = principal("alpha:alice", &["eng"]);
    let ttl = Duration::from_secs(3600);

    let issued = mint_provisioned_self_key(
        gov.clone(),
        crate::governance::SelfMintOp::Issue,
        &alice,
        "corp",
        None,
        mint_now.saturating_add(ttl.as_secs()),
        mint_now,
    )
    .await
    .expect("issues");
    let mut legacy = row(&gov, &issued.key_id).await;
    legacy.idp_provider = None;
    gov.core_store()
        .unwrap()
        .identity()
        .put_key(&legacy)
        .await
        .unwrap();
    gov.refresh_async().await.unwrap();

    let adopted = mint_provisioned_self_key(
        gov.clone(),
        crate::governance::SelfMintOp::Issue,
        &alice,
        "partner",
        None,
        mint_now.saturating_add(ttl.as_secs()),
        mint_now,
    )
    .await
    .expect("the first provider to log in adopts the legacy binding");
    assert_eq!(adopted.key_id, issued.key_id, "the same key, not a new one");
    let adopted_row = row(&gov, &issued.key_id).await;
    assert_eq!(
        adopted_row.idp_provider.as_deref(),
        Some("partner"),
        "the adoption is recorded on the row"
    );
    assert!(
        adopted_row.labels.is_empty(),
        "the adoption writes no label (1.5.5's empty labels stand)"
    );
    assert_eq!(
        mint_provisioned_self_key(
            gov.clone(),
            crate::governance::SelfMintOp::Issue,
            &alice,
            "corp",
            None,
            mint_now.saturating_add(ttl.as_secs()),
            mint_now
        )
        .await
        .unwrap_err(),
        ExchangeError::Held(SelfMintRefusal::OtherProvider),
        "after the adoption, any other provider is refused"
    );
}

/// A provisioner that provisions nothing: the hosted mint's group step, out of the way.
struct NoGroupProvision;

#[async_trait::async_trait]
impl super::super::self_keys::SelfGroupProvisioner for NoGroupProvision {
    async fn ensure_leaf(&self, _leaf: String, _parent: &str) -> Result<(), String> {
        Ok(())
    }
}

/// FINISH-g4 (8), no takeover across providers: a provider-less (1.5.5) binding is never adopted
/// by a hosted sign-in. A `github` sign-in whose subject text equals the binding's subject gets no
/// key from it, issue or refresh, and the row still names no provider; the token exchange 1.5.5
/// minted through still adopts it, after which the hosted provider stays refused. The hosted mint
/// is `DeterministicEd25519Keys::new` as `auth::login::issue_self_key` builds it; the exchange
/// opts in to adopting (`adopting_unnamed`).
#[tokio::test]
async fn a_hosted_sign_in_never_adopts_a_provider_less_binding_of_the_same_subject() {
    use super::super::self_keys::{DeterministicEd25519Keys, SelfServeKeys as _};

    let gov = gov().await;
    let mint_now = busbar_kernel::store::now();
    let ttl = Duration::from_secs(3600);
    // The same subject text two providers can both produce.
    let subject = principal("4242", &["eng"]);

    let issued = mint_provisioned_self_key(
        gov.clone(),
        crate::governance::SelfMintOp::Issue,
        &subject,
        "corp",
        None,
        mint_now.saturating_add(ttl.as_secs()),
        mint_now,
    )
    .await
    .expect("issues");
    let mut legacy = row(&gov, &issued.key_id).await;
    legacy.idp_provider = None;
    gov.core_store()
        .unwrap()
        .identity()
        .put_key(&legacy)
        .await
        .unwrap();
    gov.refresh_async().await.unwrap();

    let hosted = || {
        DeterministicEd25519Keys::new(
            gov.clone(),
            "github",
            "team".to_string(),
            None,
            Arc::new(NoGroupProvision),
        )
    };
    assert_eq!(
        hosted().issue(&subject, ttl).await.unwrap_err(),
        ExchangeError::Held(SelfMintRefusal::OtherProvider),
        "a hosted sign-in is refused the provider-less binding, not handed it"
    );
    assert_eq!(
        hosted().refresh(&subject, ttl).await.unwrap_err(),
        ExchangeError::Held(SelfMintRefusal::OtherProvider),
        "nor may a hosted refresh rotate it into its own"
    );
    let after = row(&gov, &issued.key_id).await;
    assert_eq!(
        after.idp_provider, None,
        "the binding still names no provider"
    );
    assert_eq!(
        after.generation_hash, legacy.generation_hash,
        "and was not rotated"
    );
    assert_eq!(
        self_rows(&gov, "4242").await.len(),
        1,
        "and no second binding was written for the subject"
    );

    let adopted = mint_provisioned_self_key(
        gov.clone(),
        crate::governance::SelfMintOp::Issue,
        &subject,
        "corp",
        None,
        mint_now.saturating_add(ttl.as_secs()),
        mint_now,
    )
    .await
    .expect("the token exchange still adopts the provider-less binding (1.5.5 continuity)");
    assert_eq!(adopted.key_id, issued.key_id);
    assert_eq!(
        hosted().issue(&subject, ttl).await.unwrap_err(),
        ExchangeError::Held(SelfMintRefusal::OtherProvider),
        "once named, the binding is the exchange provider's and the hosted one stays refused"
    );
}

/// A log sink for [`a_legacy_binding_adoption_is_audited_and_warned_naming_provider_and_subject`].
#[derive(Clone, Default)]
struct Said(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Said {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Said {
    fn lines_with(&self, needle: &str) -> Vec<String> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|line| line.contains(needle))
            .map(str::to_owned)
            .collect()
    }
}

/// DOCTOR RULING (2): a 1.5.5 upgrade whose configuration named several self-minting providers
/// leaves the bindings provider-less, and the first token exchange of the subject adopts one. That
/// adoption is audited (one `self_serve.adopt` / applied row naming the provider and the subject,
/// never the key) and logged once at WARN with BUSBAR-4072. A later login through the adopting
/// provider adopts nothing, so it writes no second row and no second line.
#[tokio::test]
async fn a_legacy_binding_adoption_is_audited_and_warned_naming_provider_and_subject() {
    crate::audit::auditlog::ensure_global_audit_stream_registered().await;
    let said = Said::default();
    let sink = said.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || sink.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let _logs = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();

    let gov = gov().await;
    let mint_now = busbar_kernel::store::now();
    let sub = format!("alpha:adopted-{}", busbar_kernel::door::op_id().counter());
    let who = principal(&sub, &["eng"]);
    let exp = mint_now.saturating_add(3600);
    let issued = mint_provisioned_self_key(
        gov.clone(),
        SelfMintOp::Issue,
        &who,
        "corp",
        None,
        exp,
        mint_now,
    )
    .await
    .expect("issues");
    let mut legacy = row(&gov, &issued.key_id).await;
    legacy.idp_provider = None;
    gov.core_store()
        .unwrap()
        .identity()
        .put_key(&legacy)
        .await
        .unwrap();
    gov.refresh_async().await.unwrap();
    assert!(
        said.lines_with("BUSBAR-4072").is_empty(),
        "a mint that adopts nothing logs no adoption"
    );

    for _ in 0..2 {
        let adopted = mint_provisioned_self_key(
            gov.clone(),
            SelfMintOp::Issue,
            &who,
            "partner",
            None,
            exp,
            mint_now,
        )
        .await
        .expect("the first provider to exchange adopts the legacy binding, then keeps it");
        assert_eq!(adopted.key_id, issued.key_id);
    }

    crate::audit::auditlog::flush_pending()
        .await
        .expect("the adoption's audit record is confirmed");
    let rows: Vec<_> = crate::audit::auditlog::AUDIT_LOG
        .list_filtered(0, usize::MAX, Some("self_serve.adopt"), None)
        .into_iter()
        .filter(|entry| entry.principal == sub)
        .collect();
    assert_eq!(rows.len(), 1, "one admin-log record per adoption: {rows:?}");
    assert_eq!(rows[0].outcome, "applied");
    assert_eq!(
        rows[0].resource,
        format!("subject:{sub}#provider:partner"),
        "the row names the subject and the adopting provider"
    );
    let shown = format!("{rows:?}");
    assert!(
        !shown.contains(&issued.key_id),
        "the adoption row never names the key: {shown}"
    );
    assert!(
        !shown.contains(issued.secret.expose(&crate::seal::lend()).as_str()),
        "the adoption row never carries the token"
    );

    let warned = said.lines_with("BUSBAR-4072");
    assert_eq!(warned.len(), 1, "logged once: {warned:?}");
    assert!(warned[0].contains("WARN"), "at WARN: {}", warned[0]);
    assert!(
        warned[0].contains("partner") && warned[0].contains(&sub),
        "the line names the provider and the subject: {}",
        warned[0]
    );
    assert!(
        !warned[0].contains(&issued.key_id),
        "the line never names the key: {}",
        warned[0]
    );
}

#[tokio::test]
async fn issued_key_debug_never_leaks_the_live_token() {
    let rb = bindings("test-idp-double", "eng", Some("team"));
    let v = identified("test-idp-double", principal("sam", &["eng"]));
    let (p, _team, _pools) = resolve_exchange(&v, &rb, None).unwrap();
    let now = busbar_kernel::store::now();
    let issued = mint_provisioned_self_key(
        gov().await,
        crate::governance::SelfMintOp::Issue,
        p,
        "corp",
        None,
        now.saturating_add(60),
        now,
    )
    .await
    .expect("the actual Store mints the credential whose Debug is inspected");
    let token = issued.secret.expose(&crate::seal::lend()).clone();
    let dbg = format!("{issued:?}");
    assert!(
        !dbg.contains(&token),
        "the live token must NOT appear in a derived Debug of IssuedKey: {dbg}"
    );
    assert!(
        dbg.contains("[REDACTED]"),
        "the secret field must render redacted: {dbg}"
    );

    assert!(
        dbg.contains(&issued.key_id),
        "key_id (safe id) still shows: {dbg}"
    );
}

#[derive(Clone, Default)]
struct LogBuf(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// #359 SEC-L5, CODES-C4 (designer 2A): a subject core judged unsafe to write is not written to a
/// log either: its log line states only its length and the reason, so a caller-chosen principal id
/// can neither forge a second log line nor put its text in the log.
#[test]
fn a_refused_subject_cannot_forge_a_log_line() {
    let buf = LogBuf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let refused = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        super::sanitize_self_sub("evil\n2026-01-01T00:00:00Z ERROR forged")
    });
    assert!(matches!(refused, Err(ExchangeError::BadSubject)));
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    assert_eq!(text.lines().count(), 1, "one line: {text:?}");
    assert!(
        !text.contains("evil") && !text.contains("forged"),
        "the unsafe subject is not in the log: {text:?}"
    );
    assert!(text.contains("len=38"), "its length is: {text:?}");
    assert!(text.contains("control_char"), "and the reason: {text:?}");
}
