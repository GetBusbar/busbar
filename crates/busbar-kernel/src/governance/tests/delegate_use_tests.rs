// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A2-VERIFY-USE: a delegated `bbd_` token admitted on the data plane over its root's live row,
//! as an effective key that never carries more than both the token and the root's current grant.

use super::current_credential::CurrentCredentialRefusal as Refusal;
use super::delegate_token::{
    ChainLink, DelegateKeyset, DelegateMint, DelegateMintError, DelegateScopes, MintedDelegate,
};
use super::signing::{TokenSigner, DEFAULT_KID};
use super::{GovState, NewKeySpec, VirtualKey};
use crate::plane_grants::grant::Grants;
use busbar_contract::records::ScopeRef;
use std::sync::Arc;

const START: u64 = 1_000;
const END: u64 = 2_000;
const SECRET: [u8; 32] = [9; 32];

fn signer() -> TokenSigner {
    TokenSigner::from_secret_bytes(&SECRET, DEFAULT_KID)
}

fn scope(kind: &str, value: &str) -> ScopeRef {
    ScopeRef {
        kind: kind.into(),
        value: value.into(),
    }
}

fn replace(gov: &GovState, key: VirtualKey) {
    gov.caches
        .write()
        .unwrap()
        .by_id
        .insert(key.id.clone(), Arc::new(key));
}

/// A governance with one stored root key P granted `pool: [a, b]` and `tool: [t1]`.
async fn fixture() -> (GovState, VirtualKey) {
    let core = crate::real_store::core().await;
    let gov = GovState::new_with_core(core, None, Some(signer()))
        .await
        .expect("native governance");
    let root = root_key(&gov).await;
    (gov, root)
}

async fn root_key(gov: &GovState) -> VirtualKey {
    let (key, _) = gov
        .mint_signed_async(
            NewKeySpec {
                name: "delegating root".into(),
                ..Default::default()
            },
            END,
            START,
        )
        .await
        .expect("mint");
    let mut root = key.clone();
    root.allowed_scopes = Some(vec![
        scope("pool", "a"),
        scope("pool", "b"),
        scope("tool", "t1"),
    ]);
    replace(gov, root.clone());
    root
}

struct Delegate<'a> {
    sc: &'a [(&'a str, &'a [&'a str])],
    a: Option<&'a str>,
    c: Option<u64>,
    ch: Vec<ChainLink>,
}

impl<'a> Delegate<'a> {
    fn of(sc: &'a [(&'a str, &'a [&'a str])]) -> Self {
        Self {
            sc,
            a: None,
            c: None,
            ch: Vec::new(),
        }
    }

    fn mint(&self, root: &VirtualKey) -> String {
        self.try_mint(root)
            .expect("mint delegate")
            .token
            .into_string()
    }

    fn try_mint(&self, root: &VirtualKey) -> Result<MintedDelegate, DelegateMintError> {
        let keyset = DelegateKeyset::new(&SECRET, &[]).expect("keyset");
        let sc: DelegateScopes = self
            .sc
            .iter()
            .map(|(kind, items)| {
                (
                    (*kind).to_owned(),
                    items.iter().map(|item| (*item).to_owned()).collect(),
                )
            })
            .collect();
        keyset.mint(&DelegateMint {
            sub: &root.id,
            g: super::binding_generation(&root.generation_hash),
            ch: &self.ch,
            sc: &sc,
            a: self.a,
            iat: START,
            exp: END,
            c: self.c,
            via: None,
        })
    }
}

fn reaches(key: &VirtualKey, kind: &str, item: &str) -> bool {
    Grants::of(key).permits(kind, item)
}

#[tokio::test]
async fn delegate_admitted_for_granted_scope_and_refused_for_scope_not_given() {
    let (gov, root) = fixture().await;
    let token = Delegate::of(&[("pool", &["a"])]).mint(&root);
    let proof = gov
        .verify_token_authority(&token, START, None)
        .expect("delegate admitted");
    let key = proof.original_key();
    assert_eq!(key.id, root.id, "the unit is the root's key id");
    assert!(reaches(key, "pool", "a"));
    assert!(!reaches(key, "pool", "b"), "P has b, D was not given it");
    assert!(!reaches(key, "tool", "t1"), "a kind D's sc does not name");
    assert!(key.admin.is_none());
    assert_eq!(key.expires_at, Some(END));
    let root_row = gov.lookup_by_sub(&root.id).expect("root row");
    assert!(!Arc::ptr_eq(key, &root_row), "never the root row itself");
    let current = proof.current_key(&gov, START, None).expect("current");
    assert!(reaches(&current, "pool", "a"));
    assert!(!reaches(&current, "pool", "b"), "current_key never widens");
}

#[tokio::test]
async fn delegate_reaches_nothing_through_a_mixed_or_absent_parent_grant() {
    let (gov, root) = fixture().await;
    let token = Delegate::of(&[("pool", &["a"])]).mint(&root);
    let mut mixed = root.clone();
    mixed.allowed_scopes = Some(vec![scope("pool", "*"), scope("pool", "a")]);
    replace(&gov, mixed);
    let key = gov
        .verify_token_authority(&token, START, None)
        .expect("standing root")
        .original_key()
        .clone();
    assert!(!reaches(&key, "pool", "a"), "a mixed * list grants nothing");
    assert_eq!(key.allowed_scopes.as_deref(), Some(&[][..]));

    let mut all = root.clone();
    all.allowed_scopes = Some(vec![scope("pool", "*"), scope("tool", "*")]);
    replace(&gov, all);
    let key = gov
        .verify_token_authority(&token, START, None)
        .expect("standing root")
        .original_key()
        .clone();
    assert!(reaches(&key, "pool", "a"));
    assert!(!reaches(&key, "pool", "b"));
    assert!(
        !reaches(&key, "tool", "x"),
        "P holds * of tool, D was given none"
    );

    let mut none = root.clone();
    none.allowed_scopes = None;
    replace(&gov, none);
    let key = gov
        .verify_token_authority(&token, START, None)
        .expect("standing root")
        .original_key()
        .clone();
    assert!(!reaches(&key, "pool", "a"), "no stated list is no grant");
}

#[tokio::test]
async fn delegate_with_a_star_scope_or_a_ceiling_is_refused() {
    let (gov, root) = fixture().await;
    let plain = Delegate::of(&[("pool", &["a"])]).mint(&root);
    assert!(
        gov.verify_token_authority(&plain, START, None).is_some(),
        "the same root admits a plain delegate"
    );
    // The keyset refuses to mint a `*` item, so the token is signed by hand: a forged-format
    // `*` delegate under the fleet key is still refused at use.
    let star_keyset = DelegateKeyset::new(&SECRET, &[]).expect("keyset");
    let star = crate::cold::governance::state::signing_token(
        &super::delegate_token::delegate_signing_key(&SECRET),
        super::delegate_token::DELEGATE_TOKEN_PREFIX,
        &busbar_contract::json::json!({
            "v": 1u64,
            "sub": root.id,
            "j": star_keyset.new_token_id(&root.id, None, END).expect("id"),
            "sc": { "pool": ["*"] },
            "iat": START,
            "exp": END,
            "kid": star_keyset.current_kid(),
        }),
    );
    assert!(gov.verify_token_authority(&star, START, None).is_none());
    assert_eq!(
        Delegate::of(&[("pool", &["*"])])
            .try_mint(&root)
            .map(|minted| minted.exp),
        Err(DelegateMintError::InvalidClaims)
    );
    let mut capped = Delegate::of(&[("pool", &["a"])]);
    capped.c = Some(5);
    let capped = capped.mint(&root);
    assert!(gov.verify_token_authority(&capped, START, None).is_none());
    let keyset = DelegateKeyset::new(&SECRET, &[]).expect("keyset");
    let mut chained = Delegate::of(&[("pool", &["a"])]);
    chained.ch = vec![ChainLink {
        j: keyset.new_token_id(&root.id, None, END).expect("id"),
        c: Some(7),
    }];
    let chained = chained.mint(&root);
    assert!(gov.verify_token_authority(&chained, START, None).is_none());
}

#[tokio::test]
async fn parent_narrowed_or_regrouped_after_mint_acts_on_delegate_at_once() {
    let (gov, root) = fixture().await;
    let token = Delegate::of(&[("pool", &["a"])]).mint(&root);
    let proof = gov
        .verify_token_authority(&token, START, None)
        .expect("delegate admitted");

    let mut regrouped = root.clone();
    regrouped.group = Some("moved".into());
    replace(&gov, regrouped);
    let current = proof.current_key(&gov, START, None).expect("current");
    assert_eq!(
        current.group.as_deref(),
        Some("moved"),
        "spend follows P's group"
    );
    assert!(reaches(&current, "pool", "a"));

    let mut narrowed = root.clone();
    narrowed.allowed_scopes = Some(vec![scope("pool", "b")]);
    replace(&gov, narrowed);
    let current = proof.current_key(&gov, START, None).expect("current");
    assert!(
        !reaches(&current, "pool", "a"),
        "narrowed P refuses D at once"
    );
    let fresh = gov
        .verify_token_authority(&token, START, None)
        .expect("standing root");
    assert!(!reaches(fresh.original_key(), "pool", "a"));
}

#[tokio::test]
async fn parent_standing_refusals_refuse_the_delegate() {
    let (gov, root) = fixture().await;
    let token = Delegate::of(&[("pool", &["a"])]).mint(&root);
    let proof = gov
        .verify_token_authority(&token, START, None)
        .expect("delegate admitted");
    let check = |gov: &GovState, want: Refusal| {
        assert_eq!(
            proof.current_key(gov, START, None).map(|_| ()),
            Err(want),
            "{want:?}"
        );
        assert!(gov.verify_token_authority(&token, START, None).is_none());
    };

    let mut key = root.clone();
    key.enabled = false;
    replace(&gov, key);
    check(&gov, Refusal::DisabledKey);
    let mut key = root.clone();
    key.deleted_at = Some(START);
    replace(&gov, key);
    check(&gov, Refusal::DeletedKey);
    let mut key = root.clone();
    key.expires_at = Some(START);
    replace(&gov, key);
    check(&gov, Refusal::KeyExpired);
    let mut key = root.clone();
    key.generation_hash = super::binding_marker(&key.id, "rotated");
    replace(&gov, key);
    check(&gov, Refusal::RotatedKey);
    let mut key = root.clone();
    key.binding_mode = Some(super::SELF_KEY_BINDING_MODE.into());
    key.idp_subject = Some("held-subject".into());
    replace(&gov, key);
    gov.install_transition_self_holds(std::collections::BTreeSet::from(["held-subject".into()]));
    check(&gov, Refusal::SubjectHeld);
    gov.install_transition_self_holds(std::collections::BTreeSet::new());
    replace(&gov, root.clone());
    assert!(proof.current_key(&gov, START, None).is_ok());
    assert_eq!(
        proof.current_key(&gov, END, None).map(|_| ()),
        Err(Refusal::Expired),
        "the token's own expiry"
    );
    gov.revoke_async(&root.id, "parent revoked")
        .await
        .expect("revoke");
    check(&gov, Refusal::Revoked);
}

#[tokio::test]
async fn delegate_watch_ends_at_the_earlier_of_row_and_token_expiry() {
    let (gov, root) = fixture().await;
    let token = Delegate::of(&[("pool", &["a"])]).mint(&root);
    let mut early = root.clone();
    early.expires_at = Some(END - 10);
    replace(&gov, early);
    let proof = gov
        .verify_token_authority(&token, START, None)
        .expect("delegate admitted");
    assert_eq!(proof.original_key().expires_at, Some(END - 10));
    replace(&gov, root.clone());
    let proof = gov
        .verify_token_authority(&token, START, None)
        .expect("delegate admitted");
    assert_eq!(proof.original_key().expires_at, Some(END));
}

#[tokio::test]
async fn delegate_audience_is_the_route_audience_exactly() {
    let (gov, root) = fixture().await;
    let mut bound = Delegate::of(&[("pool", &["a"])]);
    bound.a = Some("urn:test:mount");
    let bound = bound.mint(&root);
    assert!(gov.verify_token_authority(&bound, START, None).is_none());
    let proof = gov
        .verify_token_authority(&bound, START, Some("urn:test:mount"))
        .expect("bound delegate admitted at its mount");
    assert_eq!(
        proof.current_key(&gov, START, None).map(|_| ()),
        Err(Refusal::AudienceMismatch)
    );
    let plain = Delegate::of(&[("pool", &["a"])]).mint(&root);
    assert!(gov
        .verify_token_authority(&plain, START, Some("urn:test:mount"))
        .is_none());
}

#[tokio::test]
async fn delegate_signer_rotation_and_foreign_secret_are_refused() {
    let (gov, root) = fixture().await;
    let token = Delegate::of(&[("pool", &["a"])]).mint(&root);
    let proof = gov
        .verify_token_authority(&token, START, None)
        .expect("delegate admitted");
    gov.set_signing_key(Some(TokenSigner::from_secret_bytes(&[8; 32], DEFAULT_KID)));
    assert_eq!(
        proof.current_key(&gov, START, None).map(|_| ()),
        Err(Refusal::UntrustedSigner)
    );
    assert!(gov.verify_token_authority(&token, START, None).is_none());
    gov.set_signing_key(None);
    assert!(gov.verify_token_authority(&token, START, None).is_none());
}

#[tokio::test]
async fn delegate_minted_on_node_a_is_admitted_on_node_b_with_no_refresh() {
    let core = crate::real_store::core().await;
    let node_a = GovState::new_with_core(Arc::clone(&core), None, Some(signer()))
        .await
        .expect("node A");
    let (stored, _) = node_a
        .mint_signed_async(
            NewKeySpec {
                name: "fleet root".into(),
                ..Default::default()
            },
            END,
            START,
        )
        .await
        .expect("mint root");
    let node_b = GovState::new_with_core(core, None, Some(signer()))
        .await
        .expect("node B");
    let mut root = stored.clone();
    root.allowed_scopes = Some(vec![scope("pool", "a")]);
    replace(&node_a, root.clone());
    replace(&node_b, root.clone());
    let synced = node_b.denylist.synced_at();
    let token = Delegate::of(&[("pool", &["a"])]).mint(&root);
    let proof = node_b
        .verify_token_authority(&token, START, None)
        .expect("admitted on B");
    assert!(reaches(proof.original_key(), "pool", "a"));
    assert_eq!(node_b.denylist.synced_at(), synced, "no refresh ran on B");
}

#[test]
fn delegated_token_is_core_signed_so_it_is_never_exchanged_or_handed_to_another_verifier() {
    use crate::auth::audience::Bearer;
    assert!(matches!(Bearer::read("bbd_e30.sig"), Bearer::Busbar));
    assert!(matches!(Bearer::read("bbk_e30.sig"), Bearer::Busbar));
}

#[test]
fn revoked_token_hook_is_sourced_before_any_mint_route_is_mounted() {
    let router = include_str!("../../off_path/router.rs");
    let mounted = router.contains("AUTH_DELEGATE_PATH") || router.contains("/auth/delegate");
    assert!(
        !mounted || super::revocation::REVOKED_TOKENS_SOURCED,
        "a delegated-token mint route is mounted while the revoked-token set is still unsourced"
    );
}

/// A2 design s8 rotation runbook with a live delegate: (1) the next key is added as verify-only,
/// (2) the swap puts it in `signing_key` with the old one verify-only, (3) the old one is removed.
/// A delegate signed under the old key verifies in (1) and (2) and is refused in (3).
#[tokio::test]
async fn delegate_under_old_key_verifies_while_it_is_verify_only_and_not_after() {
    const NEXT: [u8; 32] = [8; 32];
    let (gov, root) = fixture().await;
    let token = Delegate::of(&[("pool", &["a"])]).mint(&root);
    let keys = |current: [u8; 32], verify_only: Vec<[u8; 32]>| super::SigningKeys {
        signer: TokenSigner::from_secret_bytes(&current, DEFAULT_KID),
        verify_only: verify_only.into_iter().map(Into::into).collect(),
    };

    gov.set_signing_keys(Some(keys(SECRET, vec![NEXT])));
    let proof = gov
        .verify_token_authority(&token, START, None)
        .expect("step 1: next key verify-only, the current key still signs the delegate");

    gov.set_signing_keys(Some(keys(NEXT, vec![SECRET])));
    assert!(
        gov.verify_token_authority(&token, START, None).is_some(),
        "step 2: the old key is verify-only, its delegate verifies"
    );
    assert!(
        proof.current_key(&gov, START, None).is_ok(),
        "step 2: a unit admitted before the swap keeps its standing"
    );

    gov.set_signing_keys(Some(keys(NEXT, Vec::new())));
    assert!(
        gov.verify_token_authority(&token, START, None).is_none(),
        "step 3: the old key is gone, its delegate is refused"
    );
    assert_eq!(
        proof.current_key(&gov, START, None).map(|_| ()),
        Err(Refusal::UntrustedSigner)
    );
}

/// The boot path builds the delegate keyset from the verify-only secrets too: a delegate signed
/// under the previous key verifies on a node booted mid-rotation, with no reload.
#[tokio::test]
async fn delegate_under_verify_only_key_verifies_on_a_node_booted_mid_rotation() {
    let core = crate::real_store::core().await;
    let minting = GovState::new_with_core(Arc::clone(&core), None, Some(signer()))
        .await
        .expect("minting node");
    let root = root_key(&minting).await;
    let token = Delegate::of(&[("pool", &["a"])]).mint(&root);
    let booted = GovState::new_with_signing_keys(
        core,
        Some(super::SigningKeys {
            signer: TokenSigner::from_secret_bytes(&[8; 32], DEFAULT_KID),
            verify_only: vec![SECRET.into()],
        }),
    )
    .await
    .expect("node booted mid-rotation");
    replace(&booted, root);
    assert!(booted.verify_token_authority(&token, START, None).is_some());
}

/// Designer 2A point 1: a config reload that removes `auth.signing_key` installs NO signing keys
/// (not "leaves the old ones"): a cursor minted under the removed key is refused afterwards.
#[tokio::test]
async fn a_reload_that_removes_the_signing_key_refuses_a_cursor_minted_under_it() {
    use crate::audit::cursor::{decode, encode, CursorEvidence};
    const REMOVED: [u8; 32] = [0x5A; 32];
    let scope = "audit.reload-removes-the-key";
    let (gov, _root) = fixture().await;
    let keys = super::SigningKeys {
        signer: TokenSigner::from_secret_bytes(&REMOVED, DEFAULT_KID),
        verify_only: Vec::new(),
    };
    // The reload that names the key installs it.
    assert!(crate::appbuild::install_gov_signing_keys(&gov, Some(keys)));
    let minted = encode("base", &CursorEvidence::default(), scope).expect("a cursor is minted");
    // The reload that names no key: the keys come from the NEW config, so none is installed.
    crate::appbuild::install_gov_signing_keys(&gov, None);
    assert_eq!(
        decode(&minted, scope),
        None,
        "a cursor minted before the reload removed the signing key is refused"
    );
}

fn rotation_meta() -> busbar_contract::records::CredentialMeta {
    busbar_contract::records::CredentialMeta {
        id: "cred_rotation".into(),
        key_id: "key_rotation".into(),
        kind: "hmac".into(),
        slot: 0,
        public_id: "pub_rotation".into(),
        secret_form: busbar_contract::records::SecretForm::Recoverable,
        created_at: START,
        updated_at: START,
        expires_at: None,
        revoked_at: None,
        revoke_reason: None,
        revision: 0,
    }
}

/// Designer 2A 15:08 point 1 (the remedy): a rotation names the old key first in
/// `auth.signing_keys_verify_only`; a row sealed under the old key still opens through it, and the
/// re-wrap pass sees it as stale (re-sealed under the new key), so every sealed row stays readable.
#[tokio::test]
async fn a_rotation_keeps_a_row_sealed_under_the_old_key_readable_through_the_rewrap() {
    const OLD: [u8; 32] = [0x31; 32];
    const NEW: [u8; 32] = [0x32; 32];
    let (gov, _root) = fixture().await;
    gov.set_signing_keys(Some(super::SigningKeys {
        signer: TokenSigner::from_secret_bytes(&OLD, DEFAULT_KID),
        verify_only: Vec::new(),
    }));
    let meta = rotation_meta();
    let sealed = gov
        .at_rest_keys()
        .expect("at-rest keys under the old signing key")
        .seal(&meta, b"row secret")
        .unwrap();
    gov.set_signing_keys(Some(super::SigningKeys {
        signer: TokenSigner::from_secret_bytes(&NEW, DEFAULT_KID),
        verify_only: vec![OLD.into()],
    }));
    let keys = gov
        .at_rest_keys()
        .expect("at-rest keys under the new signing key");
    assert_eq!(
        keys.previous_kid(),
        Some(super::at_rest::kid_of(&OLD).as_str()),
        "the previous at-rest key is the old signing key's"
    );
    let opened = super::at_rest::open(Some(&keys), &meta, &sealed).expect("opens mid-rotation");
    assert_eq!(opened.as_str(), "row secret");
    let stale = super::at_rest::stale(&keys, &meta, &sealed).expect("the re-wrap re-seals it");
    let resealed = keys.seal(&meta, stale.as_str().as_bytes()).unwrap();
    assert!(super::at_rest::stale(&keys, &meta, &resealed).is_none());
}

/// Designer 2A 15:08 point 4: no key material outlives its config. The old key named as previous
/// keeps its cursors (and its at-rest key) live; the config that drops it drops both together.
#[tokio::test]
async fn dropping_the_previous_key_drops_its_cursor_key_and_its_at_rest_key_together() {
    use crate::audit::cursor::{decode, encode, CursorEvidence};
    const OLD: [u8; 32] = [0x41; 32];
    const NEW: [u8; 32] = [0x42; 32];
    let scope = "audit.previous-key-dropped";
    let (gov, _root) = fixture().await;
    let install = |signer: [u8; 32], verify_only: Vec<[u8; 32]>| {
        gov.set_signing_keys(Some(super::SigningKeys {
            signer: TokenSigner::from_secret_bytes(&signer, DEFAULT_KID),
            verify_only: verify_only.into_iter().map(Into::into).collect(),
        }));
    };
    install(OLD, Vec::new());
    let minted = encode("base", &CursorEvidence::default(), scope).expect("a cursor is minted");
    install(NEW, vec![OLD]);
    assert!(
        decode(&minted, scope).is_some(),
        "a cursor minted under the previous key verifies mid-rotation"
    );
    install(NEW, Vec::new());
    assert_eq!(
        decode(&minted, scope),
        None,
        "the dropped previous key's cursor key is gone"
    );
    assert_eq!(gov.at_rest_keys().unwrap().previous_kid(), None);
}
