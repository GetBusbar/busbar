// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A2-CASCADE: revoke one delegated token by id with no per-delegate row (design section 6).

use super::RevokeRefusal;
use crate::governance::current_credential::VerifiedKeyAuthority;
use crate::governance::delegate_token::{
    ChainLink, DelegateKeyset, DelegateMint, DelegateScopes, MintedDelegate,
};
use crate::governance::mint_policy::MintPolicy;
use crate::governance::revocation::{RevocationCut, REVOKED_TOKEN_SWEEP_GRACE_SECS};
use crate::governance::signing::{TokenSigner, DEFAULT_KID};
use crate::governance::{GovState, NewKeySpec, VirtualKey, REVOCATION_SYNC_TTL_SECS};
use std::sync::Arc;
use std::time::Duration;

const SECRET: [u8; 32] = [9; 32];
/// How long a test delegate lives: well past every test's own run.
const TTL: u64 = 3_600;

fn keyset() -> DelegateKeyset {
    DelegateKeyset::new(&SECRET, &[]).expect("delegate keyset")
}

async fn node(core: Arc<crate::persistence::facade::CoreStore>) -> GovState {
    GovState::new_with_core(
        core,
        None,
        Some(TokenSigner::from_secret_bytes(&SECRET, DEFAULT_KID)),
    )
    .await
    .expect("native governance")
}

/// A stored root key and its own `bbk_` token.
async fn root(gov: &GovState, now: u64) -> (VirtualKey, String) {
    let (key, token) = gov
        .mint_signed_async(
            NewKeySpec {
                name: "delegating root".into(),
                ..Default::default()
            },
            now + TTL,
            now,
        )
        .await
        .expect("mint root");
    let token = token.expose(&crate::seal::lend()).to_owned();
    (key, token)
}

/// A delegate of `root` for `pool: [a]`, under the ancestors `ch`, expiring at `exp`.
fn delegate(root: &VirtualKey, ch: &[&MintedDelegate], now: u64, exp: u64) -> MintedDelegate {
    let sc = DelegateScopes::from([("pool".to_owned(), vec!["a".to_owned()])]);
    let ch: Vec<ChainLink> = ch
        .iter()
        .map(|link| ChainLink {
            j: link.id.clone(),
            c: None,
        })
        .collect();
    keyset()
        .mint(&DelegateMint {
            sub: &root.id,
            g: crate::governance::binding_generation(&root.generation_hash),
            ch: &ch,
            sc: &sc,
            a: None,
            iat: now,
            exp,
            c: None,
            via: None,
        })
        .expect("mint delegate")
}

fn verify(gov: &GovState, token: &str, now: u64) -> Option<VerifiedKeyAuthority> {
    gov.verify_token_authority(token, now, None)
}

async fn revoke(
    gov: &GovState,
    caller: &VerifiedKeyAuthority,
    id: &str,
    now: u64,
) -> Result<(), RevokeRefusal> {
    gov.revoke_delegate(&keyset(), &MintPolicy::default(), caller, id, now)
        .await
}

/// The store's identity revision: it moves with every identity write and only with one.
async fn revision(gov: &GovState) -> u64 {
    gov.core
        .identity()
        .snapshot()
        .await
        .expect("snapshot")
        .revision
}

/// A live connection's cut, watching a request admitted on `proof` as the data path watches it.
fn watched(
    gov: &GovState,
    proof: &VerifiedKeyAuthority,
) -> (
    Arc<RevocationCut>,
    crate::governance::revocation::RevocationWatch,
) {
    let cut = Arc::new(RevocationCut::default());
    let watch = gov.watch_revocation(
        proof.original_key(),
        Some(proof.expires_at()),
        proof.delegate(),
        &cut,
    );
    (cut, watch)
}

#[tokio::test]
async fn a_revoked_token_is_refused_at_once_and_its_live_stream_cut() {
    let core = crate::real_store::core().await;
    let gov = node(core).await;
    let now = crate::store::now();
    let (key, root_token) = root(&gov, now).await;
    let d = delegate(&key, &[], now, now + TTL);
    let proof = verify(&gov, &d.token, now).expect("delegate admitted");
    let (cut, _watch) = watched(&gov, &proof);
    let owner = verify(&gov, &root_token, now).expect("root admitted");

    revoke(&gov, &owner, &d.id, now).await.expect("revoked");

    assert!(
        verify(&gov, &d.token, now).is_none(),
        "the revoked token is refused at once on the node that revoked it"
    );
    assert_eq!(
        cut.revoked_subject(),
        Some(d.id.as_str()),
        "its live stream is cut, naming the revoked id"
    );
    assert!(
        verify(&gov, &root_token, now).is_some(),
        "the root key is untouched"
    );
}

#[tokio::test]
async fn a_child_whose_chain_names_the_revoked_id_is_refused_and_cut() {
    let core = crate::real_store::core().await;
    let gov = node(core).await;
    let now = crate::store::now();
    let (key, root_token) = root(&gov, now).await;
    let parent = delegate(&key, &[], now, now + TTL);
    let child = delegate(&key, &[&parent], now, now + TTL);
    let proof = verify(&gov, &child.token, now).expect("child admitted");
    let (cut, _watch) = watched(&gov, &proof);
    let owner = verify(&gov, &root_token, now).expect("root admitted");

    revoke(&gov, &owner, &parent.id, now)
        .await
        .expect("revoked");

    assert!(verify(&gov, &parent.token, now).is_none());
    assert!(
        verify(&gov, &child.token, now).is_none(),
        "a descendant dies with its ancestor, with no descendant walk"
    );
    assert_eq!(cut.revoked_subject(), Some(parent.id.as_str()));
}

#[tokio::test]
async fn a_stranger_root_and_a_forged_id_get_not_found_and_write_nothing() {
    let core = crate::real_store::core().await;
    let gov = node(core).await;
    let now = crate::store::now();
    let (key, root_token) = root(&gov, now).await;
    let (_, stranger_token) = root(&gov, now).await;
    let d = delegate(&key, &[], now, now + TTL);
    let owner = verify(&gov, &root_token, now).expect("root admitted");
    let stranger = verify(&gov, &stranger_token, now).expect("stranger admitted");
    // One character of the MAC-covered body (expiry and random part) changed: the id's tail is the
    // lineage tag, which the root check does not cover, so a change there would not forge it.
    let mut forged: Vec<char> = d.id.chars().collect();
    let at = crate::governance::delegate_token::DELEGATE_ID_PREFIX.len() + 16;
    forged[at] = if forged[at] == 'A' { 'B' } else { 'A' };
    let forged: String = forged.into_iter().collect();
    let before = revision(&gov).await;

    assert!(matches!(
        revoke(&gov, &stranger, &d.id, now).await,
        Err(RevokeRefusal::NotFound)
    ));
    assert!(matches!(
        revoke(&gov, &owner, &forged, now).await,
        Err(RevokeRefusal::NotFound)
    ));
    assert!(matches!(
        revoke(&gov, &owner, "dt_not-an-id", now).await,
        Err(RevokeRefusal::NotFound)
    ));

    assert_eq!(
        revision(&gov).await,
        before,
        "a refused revoke writes nothing"
    );
    assert!(verify(&gov, &d.token, now).is_some());
}

#[tokio::test]
async fn a_delegate_revokes_itself_but_never_its_parent_or_a_sibling() {
    let core = crate::real_store::core().await;
    let gov = node(core).await;
    let now = crate::store::now();
    let (key, _) = root(&gov, now).await;
    let parent = delegate(&key, &[], now, now + TTL);
    let child = delegate(&key, &[&parent], now, now + TTL);
    let sibling = delegate(&key, &[&parent], now, now + TTL);
    let caller = verify(&gov, &child.token, now).expect("child admitted");
    let before = revision(&gov).await;

    for other in [&parent.id, &sibling.id] {
        assert!(
            matches!(
                revoke(&gov, &caller, other, now).await,
                Err(RevokeRefusal::NotFound)
            ),
            "a child may not revoke its parent or a sibling"
        );
    }
    assert_eq!(revision(&gov).await, before);

    revoke(&gov, &caller, &child.id, now)
        .await
        .expect("a delegate may revoke itself");
    assert!(verify(&gov, &child.token, now).is_none());
    assert!(verify(&gov, &parent.token, now).is_some());
    assert!(verify(&gov, &sibling.token, now).is_some());
}

#[tokio::test]
async fn a_delegate_revokes_what_it_minted_but_never_a_grandchild_or_a_cousin() {
    let core = crate::real_store::core().await;
    let gov = node(core).await;
    let now = crate::store::now();
    let (key, _) = root(&gov, now).await;
    let parent = delegate(&key, &[], now, now + TTL);
    let uncle = delegate(&key, &[], now, now + TTL);
    let child = delegate(&key, &[&parent], now, now + TTL);
    let grandchild = delegate(&key, &[&parent, &child], now, now + TTL);
    let cousin = delegate(&key, &[&uncle], now, now + TTL);
    let caller = verify(&gov, &parent.token, now).expect("parent admitted");
    let before = revision(&gov).await;

    for other in [&grandchild.id, &cousin.id, &uncle.id] {
        assert!(
            matches!(
                revoke(&gov, &caller, other, now).await,
                Err(RevokeRefusal::NotFound)
            ),
            "a delegate revokes only an id whose MAC names it as minter"
        );
    }
    assert_eq!(
        revision(&gov).await,
        before,
        "a refused revoke writes nothing"
    );

    revoke(&gov, &caller, &child.id, now)
        .await
        .expect("a delegate may revoke a token it minted");
    assert!(verify(&gov, &child.token, now).is_none());
    assert!(
        verify(&gov, &grandchild.token, now).is_none(),
        "the grandchild dies with the child it descends from"
    );
    assert!(verify(&gov, &parent.token, now).is_some());
    assert!(verify(&gov, &cousin.token, now).is_some());
}

#[tokio::test]
async fn revoking_an_id_twice_writes_once() {
    let core = crate::real_store::core().await;
    let gov = node(core).await;
    let now = crate::store::now();
    let (key, root_token) = root(&gov, now).await;
    let d = delegate(&key, &[], now, now + TTL);
    let owner = verify(&gov, &root_token, now).expect("root admitted");
    let before = revision(&gov).await;

    revoke(&gov, &owner, &d.id, now).await.expect("revoked");
    let once = revision(&gov).await;
    assert!(once > before, "the first revoke writes its entry");
    revoke(&gov, &owner, &d.id, now)
        .await
        .expect("revoking again answers as revoked");
    assert_eq!(
        revision(&gov).await,
        once,
        "the second revoke writes nothing"
    );
}

#[tokio::test]
async fn after_its_expiry_the_entry_is_gone_from_store_and_memory() {
    let core = crate::real_store::core().await;
    let gov = node(core).await;
    let now = crate::store::now();
    let (key, root_token) = root(&gov, now).await;
    let d = delegate(&key, &[], now, now + 1);
    let owner = verify(&gov, &root_token, now).expect("root admitted");
    revoke(&gov, &owner, &d.id, now).await.expect("revoked");
    let held = gov.core.identity().snapshot().await.expect("snapshot");
    assert!(held.revoked_tokens.contains(&d.id), "the entry is stored");

    // Past the id's expiry plus the sweep's grace, by the store's own clock.
    tokio::time::sleep(Duration::from_secs(REVOKED_TOKEN_SWEEP_GRACE_SECS + 2)).await;
    // One re-sync notices the lapsed entry (memory) and runs one sweep (store).
    gov.refresh_async().await.expect("re-sync");

    assert!(
        gov.denylist.revoked_tokens.read().expect("set").is_empty(),
        "the id is gone from memory"
    );
    let after = gov.core.identity().snapshot().await.expect("snapshot");
    assert!(after.revoked_tokens.is_empty());
    assert!(
        !after.revoked_tokens_lapsed,
        "the expired entry is deleted from the store, not only skipped"
    );
}

#[tokio::test]
async fn a_revoke_on_one_node_cuts_the_stream_on_another_within_one_window() {
    let core = crate::real_store::core().await;
    let a = node(core.clone()).await;
    let t0 = crate::store::now();
    let (key, root_token) = root(&a, t0).await;
    let b = node(core).await;
    let d = delegate(&key, &[], t0, t0 + TTL);
    let on_b = verify(&b, &d.token, t0).expect("minted on A, admitted on B with no refresh");
    let (cut, _watch) = watched(&b, &on_b);
    let owner = verify(&a, &root_token, t0).expect("root admitted on A");

    revoke(&a, &owner, &d.id, t0).await.expect("revoked on A");

    // B's next refresh is due one window after its last one.
    let window = b.denylist.synced_at() + REVOCATION_SYNC_TTL_SECS;
    b.denylist.refresh_if_stale(window);
    let (subject, _) =
        tokio::time::timeout(Duration::from_secs(REVOCATION_SYNC_TTL_SECS), cut.revoked())
            .await
            .expect("B's stream is cut within one refresh window");
    assert_eq!(subject, d.id);
    assert!(verify(&b, &d.token, window).is_none());
}

#[tokio::test]
async fn the_identity_snapshot_does_not_grow_with_mints() {
    let core = crate::real_store::core().await;
    let gov = node(core).await;
    let now = crate::store::now();
    let (key, _) = root(&gov, now).await;
    let before = gov.core.identity().snapshot().await.expect("snapshot");
    for _ in 0..100 {
        let d = delegate(&key, &[], now, now + TTL);
        let proof = verify(&gov, &d.token, now).expect("delegate admitted");
        drop(watched(&gov, &proof));
    }
    let after = gov.core.identity().snapshot().await.expect("snapshot");
    assert_eq!(after.revision, before.revision);
    assert_eq!(after.keys.len(), before.keys.len());
    assert_eq!(after.credentials.len(), before.credentials.len());
    assert_eq!(after.denied.len(), before.denied.len());
    assert!(after.revoked_tokens.is_empty());
    assert!(gov.denylist.watchers.lock().expect("watchers").is_empty());
}

/// The sweep keeps a revoked-token entry for REVOCATION_SYNC_TTL_SECS (5 s) past its stated expiry: an entry
/// that expired 4 s ago is kept, one that expired 5 s ago is deleted from the store.
#[tokio::test]
async fn revoked_token_sweep_grace_secs_holds_at_its_boundary() {
    assert_eq!(REVOKED_TOKEN_SWEEP_GRACE_SECS, REVOCATION_SYNC_TTL_SECS);
    assert_eq!(REVOKED_TOKEN_SWEEP_GRACE_SECS, 5);
    for (expired_ago, swept) in [(4u64, false), (5, true)] {
        // The store reads whole seconds: start at the top of one so the steps below share it.
        while std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_millis()
            >= 200
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let core = crate::real_store::core().await;
        let gov = node(core.clone()).await;
        let now = crate::store::now();
        let (key, _) = root(&gov, now).await;
        let d = delegate(&key, &[], now - 100 - expired_ago, now - expired_ago);
        core.identity().revoke_token(&d.id).await.expect("revoked");
        let before = core.identity().snapshot().await.expect("snapshot");
        assert!(before.revoked_tokens_lapsed, "the entry is past its expiry");
        core.identity()
            .sweep_revoked_tokens(REVOKED_TOKEN_SWEEP_GRACE_SECS)
            .await
            .expect("sweep");
        let after = core.identity().snapshot().await.expect("snapshot");
        assert_eq!(
            after.revoked_tokens_lapsed, !swept,
            "expired {expired_ago} s ago: swept = {swept}"
        );
    }
}
