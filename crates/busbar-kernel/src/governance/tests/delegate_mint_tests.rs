// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A2 design v2 tests 2: every mint rule, every refused caller, the per-node rate, and no store
//! write on mint. The scope kind is one a plane declares here, not pools.

use super::super::delegate_token::{ChainLink, DelegateKeyset, DelegateScopes};
use super::super::mint_policy::MintPolicy;
use super::super::signing::{TokenSigner, DEFAULT_KID};
use super::super::{GovState, NewKeySpec};
use super::*;
use busbar_contract::records::ScopeRef;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const NOW: u64 = 1_000_000;
const END: u64 = NOW + 86_400;
const TERM: &str = "a2mint";
const KIND: &str = "a2mint_tool";
const LABEL: (&str, &str) = ("a2-delegate", "yes");

fn declare_kind() {
    crate::plane_grants::grant::declare_root_term(TERM, [KIND]);
}

fn keyset() -> DelegateKeyset {
    DelegateKeyset::new(&[7; 32], &[]).expect("delegate keyset")
}

fn delegated() -> DelegatedMintPolicy {
    DelegatedMintPolicy {
        instances: Default::default(),
        principals: DelegatedPrincipalsCfg {
            labels: std::collections::BTreeMap::from([(LABEL.0.into(), LABEL.1.into())]),
            ..Default::default()
        },
        max_ttl_secs: 900,
        max_depth: 1,
        require_ceiling: false,
        max_ceiling_micros: None,
        rate_max: 10,
        rate_window_secs: 60,
    }
}

fn policy(delegated: Option<DelegatedMintPolicy>) -> MintPolicy {
    MintPolicy {
        delegated,
        ..Default::default()
    }
}

fn scopes(kind: &str, items: &[&str]) -> DelegateScopes {
    DelegateScopes::from([(
        kind.to_string(),
        items.iter().map(|i| (*i).to_string()).collect(),
    )])
}

fn ask(kind: &str, items: &[&str], ttl_secs: u64) -> DelegateRequest {
    DelegateRequest {
        scopes: scopes(kind, items),
        ttl_secs,
        ..Default::default()
    }
}

fn direct(authority: &VerifiedKeyAuthority) -> MintCaller<'_> {
    MintCaller {
        authority: Some(authority),
        origin: CallerOrigin::Direct,
        sender_constrained: false,
        via: None,
    }
}

struct CountCommits {
    inner: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    commits: AtomicUsize,
}

impl busbar_contract::persistence::PersistenceBackend for CountCommits {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.inner.info()
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        self.inner.read(request)
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        self.inner.scan(request)
    }
    fn commit(
        &self,
        candidate: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        self.commits.fetch_add(1, Ordering::SeqCst);
        self.inner.commit(candidate, key)
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.inner.clock(dataset)
    }
}

/// A governance over `backend` and the bbk_ token of a stored key granted `grant` of [`KIND`].
async fn minted(
    backend: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    grant: &[&str],
) -> (GovState, String) {
    declare_kind();
    let core = crate::real_store::core_over(backend).await;
    let gov = GovState::new_with_core(
        core,
        None,
        Some(TokenSigner::from_secret_bytes(&[9; 32], DEFAULT_KID)),
    )
    .await
    .expect("governance");
    let (_, token) = gov
        .mint_signed_async(
            NewKeySpec {
                name: "delegator".into(),
                plane_scopes: Some(
                    grant
                        .iter()
                        .map(|value| ScopeRef {
                            kind: KIND.into(),
                            value: (*value).into(),
                        })
                        .collect(),
                ),
                labels: std::collections::BTreeMap::from([(LABEL.0.into(), LABEL.1.into())]),
                ..Default::default()
            },
            END,
            NOW,
        )
        .await
        .expect("mint stored key");
    (gov, token.expose(&crate::seal::lend()).to_owned())
}

async fn stored(grant: &[&str]) -> (GovState, String) {
    minted(crate::real_store::native_backend().await, grant).await
}

fn authority(gov: &GovState, token: &str) -> VerifiedKeyAuthority {
    gov.verify_token_authority(token, NOW, None)
        .expect("verified authority")
}

#[tokio::test]
async fn mint_writes_nothing_to_the_store() {
    let backend = Arc::new(CountCommits {
        inner: crate::real_store::native_backend().await,
        commits: AtomicUsize::new(0),
    });
    let (gov, token) = minted(backend.clone(), &["a", "b"]).await;
    let proof = authority(&gov, &token);
    let keys = keyset();
    let before = backend.commits.load(Ordering::SeqCst);
    let minted = gov
        .mint_delegate(
            &keys,
            &policy(Some(delegated())),
            &direct(&proof),
            &ask(KIND, &["a"], 300),
            NOW,
        )
        .expect("mint");
    tokio::task::yield_now().await;
    assert_eq!(
        backend.commits.load(Ordering::SeqCst),
        before,
        "mint commits nothing"
    );
    assert_eq!(minted.exp, NOW + 300);
    let claims = keys
        .verify(&minted.token, NOW, None)
        .expect("delegate verifies");
    assert_eq!(claims.sub, proof.original_key().id);
    assert_eq!(claims.sc, scopes(KIND, &["a"]));
    assert!(claims.ch.is_empty());
    assert_eq!(claims.a, None);
    assert_eq!(claims.j, minted.id);
}

#[tokio::test]
async fn scopes_are_a_subset_of_the_caller_grant_judged_deny_by_default() {
    let mint = |gov: &GovState, proof: &VerifiedKeyAuthority, kind: &str, items: &[&str]| {
        gov.mint_delegate(
            &keyset(),
            &policy(Some(delegated())),
            &direct(proof),
            &ask(kind, items, 300),
            NOW,
        )
        .map(|_| ())
    };
    // No grant of the kind: nothing to delegate.
    let (gov, token) = stored(&[]).await;
    let proof = authority(&gov, &token);
    assert_eq!(
        mint(&gov, &proof, KIND, &["a"]),
        Err(MintRefusal::ScopeNotHeld)
    );
    // `["*"]` reaches every named item, but `*` itself is never delegated.
    let (gov, token) = stored(&["*"]).await;
    let proof = authority(&gov, &token);
    assert_eq!(mint(&gov, &proof, KIND, &["anything"]), Ok(()));
    assert_eq!(
        mint(&gov, &proof, KIND, &["*"]),
        Err(MintRefusal::ScopeInvalid)
    );
    // `*` beside names grants nothing of the kind.
    let mut mixed = proof.original_key().as_ref().clone();
    mixed.allowed_scopes = Some(
        ["*", "a"]
            .iter()
            .map(|value| ScopeRef {
                kind: KIND.into(),
                value: (*value).into(),
            })
            .collect(),
    );
    let mixed = Presented {
        key: &mixed,
        exp: END,
        aud: None,
        generation: None,
        delegate: None,
        via: None,
    };
    assert_eq!(
        gov.mint_presented(
            &keyset(),
            None,
            &delegated(),
            mixed,
            &ask(KIND, &["a"], 300),
            NOW
        )
        .map(|_| ()),
        Err(MintRefusal::ScopeNotHeld)
    );
    // A listed grant: only its items; empty items, empty kinds and undeclared kinds are refused.
    let (gov, token) = stored(&["a", "b"]).await;
    let proof = authority(&gov, &token);
    assert_eq!(mint(&gov, &proof, KIND, &["a", "b"]), Ok(()));
    assert_eq!(
        mint(&gov, &proof, KIND, &["c"]),
        Err(MintRefusal::ScopeNotHeld)
    );
    assert_eq!(
        mint(&gov, &proof, KIND, &[""]),
        Err(MintRefusal::ScopeInvalid)
    );
    assert_eq!(
        mint(&gov, &proof, KIND, &[]),
        Err(MintRefusal::ScopeInvalid)
    );
    assert_eq!(
        mint(&gov, &proof, "", &["a"]),
        Err(MintRefusal::ScopeInvalid)
    );
    assert_eq!(
        mint(&gov, &proof, "a2mint_undeclared_kind", &["a"]),
        Err(MintRefusal::ScopeInvalid)
    );
    let empty = DelegateRequest {
        ttl_secs: 300,
        ..Default::default()
    };
    assert_eq!(
        gov.mint_delegate(
            &keyset(),
            &policy(Some(delegated())),
            &direct(&proof),
            &empty,
            NOW
        )
        .map(|_| ()),
        Err(MintRefusal::ScopeInvalid)
    );
}

#[tokio::test]
async fn audience_is_kept_never_added_dropped_or_changed() {
    let (gov, token) = stored(&["a"]).await;
    let keys = keyset();
    let policy = policy(Some(delegated()));
    let plain = authority(&gov, &token);
    let mut request = ask(KIND, &["a"], 300);
    request.audience = Some("urn:test:x".into());
    assert_eq!(
        gov.mint_delegate(&keys, &policy, &direct(&plain), &request, NOW)
            .map(|_| ()),
        Err(MintRefusal::AudienceChanged),
        "none to X is refused"
    );
    let signer = TokenSigner::from_secret_bytes(&[9; 32], DEFAULT_KID);
    let key = plain.original_key();
    let bound = signer.mint_for_audience(&key.id, END, plain.generation(), "urn:test:x", None);
    let bound = gov
        .verify_token_authority(&bound, NOW, Some("urn:test:x"))
        .expect("bound authority");
    let kept = gov
        .mint_delegate(
            &keys,
            &policy,
            &direct(&bound),
            &ask(KIND, &["a"], 300),
            NOW,
        )
        .expect("X to X");
    let claims = keys
        .verify(&kept.token, NOW, Some("urn:test:x"))
        .expect("bound delegate");
    assert_eq!(claims.a.as_deref(), Some("urn:test:x"));
    assert_eq!(
        gov.mint_delegate(&keys, &policy, &direct(&bound), &request, NOW)
            .map(|_| ()),
        Ok(())
    );
    request.audience = Some("urn:test:y".into());
    assert_eq!(
        gov.mint_delegate(&keys, &policy, &direct(&bound), &request, NOW)
            .map(|_| ()),
        Err(MintRefusal::AudienceChanged),
        "X to Y is refused"
    );
}

#[tokio::test]
async fn ttl_is_capped_by_both_policies_and_clamped_to_the_presented_token() {
    let (gov, token) = stored(&["a"]).await;
    let proof = authority(&gov, &token);
    let keys = keyset();
    let run = |policy: &MintPolicy, ttl: u64, now: u64| {
        gov.mint_delegate(&keys, policy, &direct(&proof), &ask(KIND, &["a"], ttl), now)
    };
    let open = policy(Some(delegated()));
    assert_eq!(
        run(&open, 901, NOW).map(|_| ()),
        Err(MintRefusal::TtlRefused)
    );
    assert_eq!(run(&open, 0, NOW).map(|_| ()), Err(MintRefusal::TtlRefused));
    let block = MintPolicy {
        block_max_ttl_secs: Some(60),
        ..policy(Some(delegated()))
    };
    assert_eq!(
        run(&block, 61, NOW).map(|_| ()),
        Err(MintRefusal::TtlRefused)
    );
    assert_eq!(run(&block, 60, NOW).expect("within both").exp, NOW + 60);
    // The presented bbk_ token ends at END: a delegate never outlives it.
    assert_eq!(run(&open, 900, END - 10).expect("clamped").exp, END);
}

#[tokio::test]
async fn a_ceiling_is_refused_until_one_is_enforced() {
    let (gov, token) = stored(&["a"]).await;
    let proof = authority(&gov, &token);
    let mut request = ask(KIND, &["a"], 300);
    request.spend_ceiling_micros = Some(1_000);
    assert_eq!(
        gov.mint_delegate(
            &keyset(),
            &policy(Some(delegated())),
            &direct(&proof),
            &request,
            NOW
        )
        .map(|_| ()),
        Err(MintRefusal::CeilingUnenforced)
    );
    let required = DelegatedMintPolicy {
        require_ceiling: true,
        ..delegated()
    };
    assert_eq!(
        gov.mint_delegate(
            &keyset(),
            &policy(Some(required)),
            &direct(&proof),
            &ask(KIND, &["a"], 300),
            NOW
        )
        .map(|_| ()),
        Err(MintRefusal::CeilingUnenforced)
    );
}

#[tokio::test]
async fn each_refused_caller_has_its_own_reason() {
    let (gov, token) = stored(&["a"]).await;
    let proof = authority(&gov, &token);
    let keys = keyset();
    let open = policy(Some(delegated()));
    let request = ask(KIND, &["a"], 300);
    let refused = |policy: &MintPolicy, caller: &MintCaller<'_>| {
        gov.mint_delegate(&keys, policy, caller, &request, NOW)
            .map(|_| ())
    };
    assert_eq!(
        refused(&policy(None), &direct(&proof)),
        Err(MintRefusal::Disabled)
    );
    assert_eq!(MintRefusal::Disabled.reason(), "delegated_mint disabled");
    let outside = DelegatedMintPolicy {
        principals: DelegatedPrincipalsCfg {
            ids: vec!["someone-else".into()],
            ..Default::default()
        },
        ..delegated()
    };
    assert_eq!(
        refused(&policy(Some(outside)), &direct(&proof)),
        Err(MintRefusal::PrincipalNotAllowed)
    );
    let synthesized = MintCaller {
        authority: None,
        ..direct(&proof)
    };
    assert_eq!(
        refused(&open, &synthesized),
        Err(MintRefusal::SynthesizedPrincipal)
    );
    for (origin, why) in [
        (CallerOrigin::Ticket, MintRefusal::Ticket),
        (CallerOrigin::NestedChild, MintRefusal::ChildUnit),
        (CallerOrigin::HookChild, MintRefusal::ChildUnit),
    ] {
        let caller = MintCaller {
            origin,
            ..direct(&proof)
        };
        assert_eq!(refused(&open, &caller), Err(why));
    }
    let bound = MintCaller {
        sender_constrained: true,
        ..direct(&proof)
    };
    assert_eq!(refused(&open, &bound), Err(MintRefusal::SenderConstrained));
    let (other, other_token) = stored(&["a"]).await;
    let foreign = authority(&other, &other_token);
    assert_eq!(
        refused(&open, &direct(&foreign)),
        Err(MintRefusal::ForeignAuthority)
    );

    let delegated = delegated();
    let mut admin = proof.original_key().as_ref().clone();
    admin.admin = Some(busbar_contract::records::AdminGrant {
        scope: "full".into(),
        verbs: Vec::new(),
    });
    let presented = |key| Presented {
        key,
        exp: END,
        aud: None,
        generation: None,
        delegate: None,
        via: None,
    };
    assert_eq!(
        gov.mint_presented(&keys, None, &delegated, presented(&admin), &request, NOW)
            .map(|_| ()),
        Err(MintRefusal::AdminKey)
    );
    let mut held = proof.original_key().as_ref().clone();
    held.idp_subject = Some("held-subject".into());
    gov.install_transition_self_holds(std::collections::BTreeSet::from(["held-subject".into()]));
    assert_eq!(
        gov.mint_presented(&keys, None, &delegated, presented(&held), &request, NOW)
            .map(|_| ()),
        Err(MintRefusal::SubjectHeld)
    );
}

#[tokio::test]
async fn depth_bounds_a_delegate_caller_which_narrows_its_own_scopes_and_extends_the_chain() {
    let (gov, token) = stored(&["a", "b"]).await;
    let proof = authority(&gov, &token);
    let keys = keyset();
    let parent = gov
        .mint_delegate(
            &keys,
            &policy(Some(delegated())),
            &direct(&proof),
            &ask(KIND, &["a"], 600),
            NOW,
        )
        .expect("parent");
    let claims = keys
        .verify(&parent.token, NOW, None)
        .expect("parent claims");
    let as_delegate = Presented {
        key: proof.original_key(),
        exp: claims.exp,
        aud: None,
        generation: claims.g.as_deref(),
        delegate: Some(&claims),
        via: None,
    };
    let depth_one = delegated();
    assert_eq!(
        gov.mint_presented(
            &keys,
            None,
            &depth_one,
            as_delegate,
            &ask(KIND, &["a"], 300),
            NOW
        )
        .map(|_| ()),
        Err(MintRefusal::DepthExceeded)
    );
    let depth_two = DelegatedMintPolicy {
        max_depth: 2,
        ..delegated()
    };
    assert_eq!(
        gov.mint_presented(
            &keys,
            None,
            &depth_two,
            as_delegate,
            &ask(KIND, &["b"], 300),
            NOW
        )
        .map(|_| ()),
        Err(MintRefusal::ScopeNotHeld),
        "the root holds b but the parent delegate was not given it"
    );
    let child = gov
        .mint_presented(
            &keys,
            None,
            &depth_two,
            as_delegate,
            &ask(KIND, &["a"], 900),
            NOW,
        )
        .expect("child");
    assert_eq!(child.exp, claims.exp, "a child never outlives its parent");
    let child = keys.verify(&child.token, NOW, None).expect("child claims");
    assert_eq!(
        child.ch,
        vec![ChainLink {
            j: claims.j.clone(),
            c: None
        }]
    );
    assert_eq!(child.sub, claims.sub);
}

#[tokio::test]
async fn rate_is_per_root_per_window_and_a_full_table_refuses() {
    let (gov, token) = stored(&["a"]).await;
    let proof = authority(&gov, &token);
    let keys = keyset();
    let limited = policy(Some(DelegatedMintPolicy {
        rate_max: 2,
        ..delegated()
    }));
    let run = |now: u64| {
        gov.mint_delegate(
            &keys,
            &limited,
            &direct(&proof),
            &ask(KIND, &["a"], 300),
            now,
        )
        .map(|_| ())
    };
    assert_eq!(run(NOW), Ok(()));
    assert_eq!(run(NOW + 1), Ok(()));
    assert_eq!(run(NOW + 2), Err(MintRefusal::RateLimited));
    assert_eq!(run(NOW + 60), Ok(()), "a new window");

    let rate = MintRate::default();
    for n in 0..RATE_TRACKED_MAX {
        rate.charge(&n.to_string(), NOW, 1, 60).expect("tracked");
    }
    assert_eq!(
        rate.charge("one-more", NOW, 1, 60),
        Err(MintRefusal::RateTableFull)
    );
    assert_eq!(rate.charge("0", NOW, 1, 60), Err(MintRefusal::RateLimited));
    assert_eq!(
        rate.charge("one-more", NOW + 60, 1, 60),
        Ok(()),
        "ended windows hold no limit"
    );
}

#[test]
fn the_policy_is_absent_unless_enabled() {
    let mut cfg = crate::config::DelegatedMintCfg::default();
    assert_eq!(DelegatedMintPolicy::from_cfg(&cfg), None);
    cfg.enabled = true;
    cfg.max_ttl = Some("15m".into());
    let resolved = DelegatedMintPolicy::from_cfg(&cfg).expect("enabled");
    assert_eq!(
        (resolved.max_ttl_secs, resolved.rate_window_secs),
        (900, 60)
    );
}
