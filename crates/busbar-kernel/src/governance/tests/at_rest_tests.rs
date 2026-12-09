// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::governance::{GovState, NewKeySpec};
use busbar_contract::records::{CredentialSecret, SecretForm};
use std::sync::Arc;

fn meta(id: &str, public_id: &str) -> CredentialMeta {
    CredentialMeta {
        id: id.to_string(),
        key_id: "vk_1".to_string(),
        kind: "signed-request".to_string(),
        slot: 0,
        public_id: public_id.to_string(),
        secret_form: SecretForm::Recoverable,
        created_at: 0,
        updated_at: 0,
        expires_at: None,
        revoked_at: None,
        revoke_reason: None,
        revision: 0,
    }
}

fn keys(seed: u8, prev: Option<u8>) -> AtRestKeys {
    let prev = prev.map(|p| [p; 32]);
    AtRestKeys::new(&[seed; 32], prev.as_ref().map(|p| &p[..]))
}

fn with_kid(envelope: &str, kid: &str) -> String {
    let rest = envelope.strip_prefix("v1:aead:").expect("sealed");
    let (_, tail) = rest.split_once(':').expect("kid");
    format!("v1:aead:{kid}:{tail}")
}

#[test]
fn a_sealed_secret_opens_only_for_its_row_and_its_key() {
    let k = keys(7, None);
    let m = meta("cred_a", "AKIA1");
    let sealed = k.seal(&m, b"wJalrXUtnFEMI/K7MDENG").unwrap();
    assert!(
        sealed.starts_with(&format!("v1:aead:{}:", k.kid())),
        "{sealed}"
    );
    assert!(!sealed.contains("wJalrXUtnFEMI"));
    assert_eq!(
        open(Some(&k), &m, &sealed).as_deref(),
        Some("wJalrXUtnFEMI/K7MDENG")
    );

    assert_ne!(sealed, k.seal(&m, b"wJalrXUtnFEMI/K7MDENG").unwrap());

    assert!(open(Some(&k), &meta("cred_b", "AKIA1"), &sealed).is_none());
    assert!(open(Some(&k), &meta("cred_a", "AKIA2"), &sealed).is_none());

    let other = keys(8, None);
    assert!(open(Some(&other), &m, &sealed).is_none());
    assert!(open(Some(&other), &m, &with_kid(&sealed, other.kid())).is_none());
    assert!(open(None, &m, &sealed).is_none());

    let mut altered = sealed.clone();
    let last = altered.pop().unwrap();
    altered.push(if last == 'A' { 'B' } else { 'A' });
    assert!(open(Some(&k), &m, &altered).is_none());
}

#[test]
fn a_row_written_before_1_6_0_still_opens_and_an_unknown_scheme_does_not() {
    let m = meta("cred_a", "AKIA1");
    assert_eq!(open(None, &m, "v1:plain:legacy").as_deref(), Some("legacy"));
    assert!(is_plain("v1:plain:legacy"));
    assert!(open(Some(&keys(7, None)), &m, "v2:other:x").is_none());
    assert!(open(Some(&keys(7, None)), &m, "legacy").is_none());
}

#[test]
fn the_key_never_prints() {
    let k = keys(7, Some(8));
    let text = format!("{k:?}");
    assert_eq!(
        text,
        format!(
            "AtRestKeys {{ kid: \"{}\", previous: Some(\"{}\"), .. }}",
            k.kid(),
            keys(8, None).kid()
        )
    );
}

#[test]
fn the_kid_is_derived_from_the_key_and_is_not_its_bytes() {
    let a = keys(7, None);
    assert_eq!(a.kid().len(), 16);
    assert!(a.kid().bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(a.kid(), keys(7, None).kid());
    assert_ne!(a.kid(), keys(8, None).kid());
    assert!(!hex::encode([7_u8; 32]).contains(a.kid()));
}

#[test]
fn the_previous_key_still_opens_a_row_it_sealed() {
    let a = keys(1, None);
    let m = meta("cred_a", "AKIA1");
    let sealed = a.seal(&m, b"wJalrXUtnFEMI/K7MDENG").unwrap();
    assert_eq!(
        open(Some(&keys(2, Some(1))), &m, &sealed).as_deref(),
        Some("wJalrXUtnFEMI/K7MDENG")
    );

    assert!(open(Some(&keys(3, Some(4))), &m, &sealed).is_none());
}

async fn signing_gov(store: Arc<crate::persistence::facade::CoreStore>, seed: u8) -> GovState {
    let signer = crate::governance::signing::TokenSigner::from_secret_bytes(
        &[seed; 32],
        crate::governance::signing::DEFAULT_KID,
    );
    GovState::new_with_core(store, None, Some(signer))
        .await
        .unwrap()
}

async fn node(
    store: Arc<crate::persistence::facade::CoreStore>,
    seed: u8,
    prev: Option<u8>,
) -> GovState {
    let g = signing_gov(store, 7).await;
    g.set_at_rest_keys(Some(keys(seed, prev)));
    g
}

async fn try_mint(g: &GovState) -> crate::governance::RecordStoreResult<(String, String)> {
    let kind = crate::tests::frozen_text("signed_credential_kind");
    let shape = busbar_contract::auth_calls::IssuedShape {
        id_prefix: "AKIA".to_string(),
        id_len: 20,
        id_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".to_string(),
        secret_len: 40,
        secret_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            .to_string(),
    };
    let (_, _, public_id, secret) = g
        .mint_signed_with_credential_async(
            NewKeySpec {
                name: "at-rest".to_string(),
                ..Default::default()
            },
            2_000_000_000,
            1_700_000_000,
            kind.as_text().expect("the frozen credential kind is text"),
            &shape,
        )
        .await?;
    Ok((public_id, secret.expose(&crate::seal::lend()).clone()))
}

async fn mint(g: &GovState) -> (String, String) {
    try_mint(g).await.unwrap()
}

fn now() -> u64 {
    crate::store::now()
}

fn read(g: &GovState, public_id: &str) -> (String, bool) {
    let kind = crate::tests::frozen_text("signed_credential_kind");
    let (s, live) = g.credential_secret(
        kind.as_text().expect("the frozen credential kind is text"),
        public_id,
        now(),
    );
    (s.expose(&crate::seal::lend()).clone(), live)
}

async fn row(store: &crate::persistence::facade::CoreStore) -> CredentialSecret {
    let rows = store.identity().list_credentials_since(0).await.unwrap();
    assert_eq!(rows.len(), 1);
    rows.into_iter().next().unwrap()
}

fn kid_of(envelope: &str) -> &str {
    sealed_kid(envelope).expect("a sealed envelope")
}

#[tokio::test]
async fn a_minted_recoverable_credential_reaches_the_store_sealed_and_still_authenticates() {
    let store = crate::real_store::core().await;
    let g = node(store.clone(), 1, None).await;
    let (public_id, secret) = mint(&g).await;
    let r = row(&store).await;
    assert!(r.secret.starts_with("v1:aead:"), "not sealed");
    assert_eq!(kid_of(&r.secret), keys(1, None).kid());
    assert!(!r.secret.contains(&secret));
    assert_eq!(read(&g, &public_id), (secret, true));
}

#[tokio::test]
async fn a_credential_is_sealed_under_the_key_derived_from_the_signing_key() {
    let store = crate::real_store::core().await;
    let g = signing_gov(store.clone(), 7).await;
    let (public_id, secret) = mint(&g).await;
    let r = row(&store).await;
    assert_eq!(kid_of(&r.secret), AtRestKeys::new(&[7; 32], None).kid());
    assert!(!r.secret.contains(&secret));
    assert_eq!(read(&g, &public_id), (secret.clone(), true));
    let restarted = signing_gov(store.clone(), 7).await;
    assert_eq!(read(&restarted, &public_id), (secret, true));
}

#[tokio::test]
async fn rotation_reseals_a_row_under_the_new_key_and_it_still_authenticates() {
    let store = crate::real_store::core().await;
    let (public_id, secret) = mint(&node(store.clone(), 1, None).await).await;
    let before = row(&store).await;
    assert_eq!(kid_of(&before.secret), keys(1, None).kid());

    let rotated = node(store.clone(), 2, Some(1)).await;
    assert_eq!(read(&rotated, &public_id), (secret.clone(), true));

    let pass = rotated.rewrap_credentials_async(now()).await.unwrap();
    assert_eq!((pass.resealed, pass.pending), (1, 0), "{pass:?}");
    let after = row(&store).await;
    assert_eq!(kid_of(&after.secret), keys(2, None).kid());
    assert!(!after.secret.contains(&secret));
    assert_eq!(after.meta.id, before.meta.id);
    assert_eq!(read(&rotated, &public_id), (secret.clone(), true));

    assert_eq!(
        read(&node(store.clone(), 2, None).await, &public_id),
        (secret, true)
    );

    let again = rotated.rewrap_credentials_async(now()).await.unwrap();
    assert_eq!((again.resealed, again.pending), (0, 0), "{again:?}");
}

#[tokio::test]
async fn two_nodes_rotating_together_reseal_a_row_once() {
    let store = crate::real_store::core().await;
    let (public_id, secret) = mint(&node(store.clone(), 1, None).await).await;
    let x = node(store.clone(), 2, Some(1)).await;
    let y = node(store.clone(), 2, Some(1)).await;

    let candidates = store.identity().list_credentials_since(0).await.unwrap();
    let first = x
        .rewrap_rows_async(candidates.clone(), now())
        .await
        .unwrap();
    let second = y.rewrap_rows_async(candidates, now()).await.unwrap();
    assert_eq!(first.resealed + second.resealed, 1, "{first:?} {second:?}");
    assert_eq!(kid_of(&row(&store).await.secret), keys(2, None).kid());
    assert_eq!(read(&y, &public_id), (secret, true));
}

#[tokio::test]
async fn a_rewrap_never_revives_a_revoked_row() {
    let store = crate::real_store::core().await;
    let (public_id, _) = mint(&node(store.clone(), 1, None).await).await;
    let rotated = node(store.clone(), 2, Some(1)).await;
    let candidates = store.identity().list_credentials_since(0).await.unwrap();
    store
        .identity()
        .revoke_credential(&candidates[0].meta.id, "leaked")
        .await
        .unwrap();
    let pass = rotated.rewrap_rows_async(candidates, now()).await.unwrap();
    assert_eq!(pass.resealed, 0, "{pass:?}");
    let r = row(&store).await;
    assert!(r.meta.revoked_at.is_some(), "the revocation was undone");
    assert!(r.secret.is_empty(), "revocation must retire the envelope");
    assert_eq!(r.meta.secret_form, SecretForm::None);
    rotated.refresh_async().await.unwrap();
    assert!(!read(&rotated, &public_id).1);
}

#[tokio::test]
async fn a_row_under_neither_key_does_not_authenticate() {
    let store = crate::real_store::core().await;
    let (public_id, secret) = mint(&node(store.clone(), 1, None).await).await;
    let stranger = node(store.clone(), 3, Some(4)).await;
    let (got, live) = read(&stranger, &public_id);
    assert!(!live);
    assert_ne!(got, secret);
    assert_eq!(got, "");
    let pass = stranger.rewrap_credentials_async(now()).await.unwrap();
    assert_eq!((pass.resealed, pass.pending), (0, 0), "{pass:?}");
    assert_eq!(kid_of(&row(&store).await.secret), keys(1, None).kid());

    assert!(!read(&signing_gov(store, 7).await, &public_id).1);
}

async fn legacy_store() -> (Arc<crate::persistence::facade::CoreStore>, String, String) {
    let source = crate::real_store::core().await;
    let (public_id, secret) = mint(&node(source.clone(), 1, None).await).await;
    let mut legacy = row(&source).await;
    legacy.secret = format!("v1:plain:{secret}").into();
    let key = source
        .identity()
        .get_key(&legacy.meta.key_id)
        .await
        .unwrap()
        .unwrap();
    let store = crate::real_store::core().await;
    store.identity().put_key(&key).await.unwrap();
    store.identity().put_credential(&legacy).await.unwrap();
    (store, public_id, secret)
}

#[tokio::test]
async fn a_legacy_plain_row_is_resealed_under_the_key() {
    let (store, public_id, secret) = legacy_store().await;
    let g = node(store.clone(), 1, None).await;
    g.refresh_async().await.unwrap();
    assert_eq!(read(&g, &public_id), (secret.clone(), true));

    let pass = g.rewrap_credentials_async(now()).await.unwrap();
    assert_eq!((pass.resealed, pass.pending), (1, 0), "{pass:?}");
    let r = row(&store).await;
    assert_eq!(kid_of(&r.secret), keys(1, None).kid());
    assert!(!r.secret.contains(&secret));
    assert_eq!(read(&g, &public_id), (secret, true));
}

/// Counter cells by `name{labels}`, for `metrics::with_local_recorder`.
#[derive(Default)]
struct Counted(
    std::sync::Mutex<std::collections::BTreeMap<String, Arc<std::sync::atomic::AtomicU64>>>,
);

impl Counted {
    fn get(&self, series: &str) -> u64 {
        self.0
            .lock()
            .unwrap()
            .get(series)
            .map_or(0, |n| n.load(std::sync::atomic::Ordering::Relaxed))
    }
}

impl metrics::Recorder for Counted {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let labels = key
            .labels()
            .map(|l| format!("{}={}", l.key(), l.value()))
            .collect::<Vec<_>>()
            .join(",");
        let cell = Arc::clone(
            self.0
                .lock()
                .unwrap()
                .entry(format!("{}{{{labels}}}", key.name()))
                .or_default(),
        );
        metrics::Counter::from_arc(cell)
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// SECRETS-AUDIT SA-16 (ruling 2A-sec 25 Nov 11:18): once a keyed node's boot re-seal pass has
/// completed, every legacy row it could re-seal is sealed, so a `v1:plain:` row it then reads was
/// written by someone else: a store writer planting a credential he knows. The node refuses it
/// (counted, never used), keeps refusing under the keys a reload installs, and its re-wrap pass
/// does not launder it into a sealed row. An unkeyed node keeps plain as its form.
#[tokio::test]
async fn a_keyed_node_refuses_a_plain_row_after_its_boot_reseal_pass() {
    let (store, public_id, secret) = legacy_store().await;
    let g = node(store.clone(), 1, None).await;
    g.refresh_async().await.unwrap();
    // Before the pass completes the row is read as today.
    assert_eq!(read(&g, &public_id), (secret.clone(), true));

    // The boot pass completed: a plain row the node holds now is not one the pass left behind.
    g.refuse_plain_at_rest();
    let counted = Counted::default();
    let refused = metrics::with_local_recorder(&counted, || read(&g, &public_id));
    assert_eq!(
        refused,
        (String::new(), false),
        "a planted plain row authenticated"
    );
    assert_eq!(
        counted.get("busbar_credential_at_rest_plain_refused_total{}"),
        1,
        "the refusal is counted"
    );

    // The re-wrap pass leaves it plain (refused), never re-sealing the planted value.
    let pass = g.rewrap_credentials_async(now()).await.unwrap();
    assert_eq!((pass.resealed, pass.pending), (0, 0), "{pass:?}");
    let r = row(&store).await;
    assert!(is_plain(&r.secret), "the planted row was sealed");
    assert_eq!(read(&g, &public_id), (String::new(), false));

    // A reload's keys (the same key, or a rotation) carry the boot's decision.
    g.set_at_rest_keys(Some(keys(2, Some(1))));
    assert_eq!(read(&g, &public_id), (String::new(), false));
    g.set_signing_key(Some(
        crate::governance::signing::TokenSigner::from_secret_bytes(
            &[1; 32],
            crate::governance::signing::DEFAULT_KID,
        ),
    ));
    assert!(g.at_rest_enabled());
    assert_eq!(read(&g, &public_id), (String::new(), false));

    // An unkeyed node keeps plain as its form.
    g.set_at_rest_keys(None);
    assert_eq!(read(&g, &public_id), (secret, true));
}

/// SA-16: the refusal is the keys' own, so every reader of a plain envelope under them refuses it;
/// keys that never completed a boot pass read it as before.
#[test]
fn keys_that_refuse_plain_never_open_or_reseal_a_plain_row() {
    let m = meta("cred_a", "AKIA1");
    let k = keys(7, None);
    assert_eq!(
        open(Some(&k), &m, "v1:plain:legacy").as_deref(),
        Some("legacy")
    );
    assert_eq!(stale(&k, &m, "v1:plain:legacy").as_deref(), Some("legacy"));
    k.refuse_plain();
    assert!(open(Some(&k), &m, "v1:plain:legacy").is_none());
    assert!(stale(&k, &m, "v1:plain:legacy").is_none());
    assert_eq!(open(None, &m, "v1:plain:legacy").as_deref(), Some("legacy"));
    let sealed = k.seal(&m, b"wJalrXUtnFEMI/K7MDENG").unwrap();
    assert_eq!(
        open(Some(&k), &m, &sealed).as_deref(),
        Some("wJalrXUtnFEMI/K7MDENG")
    );
}

mod immutable_store {
    use super::*;
    async fn rewrap(legacy_plaintext: bool) {
        let (backing, public_id, secret) = if legacy_plaintext {
            legacy_store().await
        } else {
            let backing = crate::real_store::core().await;
            let (public_id, secret) = mint(&node(backing.clone(), 1, None).await).await;
            (backing, public_id, secret)
        };
        let before = row(&backing).await;
        let store = backing.clone();
        let mut forbidden = before.clone();
        forbidden.secret = "v1:plain:replacement".to_owned().into();
        assert!(store.identity().put_credential(&forbidden).await.is_err());
        assert_eq!(row(&backing).await.secret, before.secret);

        let rotated = GovState::new_with_core(store.clone(), None, None)
            .await
            .unwrap();
        rotated.set_at_rest_keys(Some(keys(2, Some(1))));
        assert_eq!(read(&rotated, &public_id), (secret.clone(), true));
        let pass = rotated.rewrap_credentials_async(now()).await.unwrap();
        assert_eq!((pass.resealed, pass.pending), (1, 0), "{pass:?}");
        let after = row(&backing).await;
        assert_eq!(kid_of(&after.secret), keys(2, None).kid());
        assert_eq!(after.meta.id, before.meta.id);
        assert_eq!(after.meta.key_id, before.meta.key_id);
        assert_eq!(after.meta.public_id, before.meta.public_id);
        assert_eq!(after.meta.revoked_at, before.meta.revoked_at);
        assert!(!after.secret.contains(&secret));
        assert!(after.meta.revision > before.meta.revision);

        let retired = GovState::new_with_core(store.clone(), None, None)
            .await
            .unwrap();
        retired.set_at_rest_keys(Some(keys(2, None)));
        assert_eq!(read(&retired, &public_id), (secret, true));
        assert!(store.identity().put_credential(&forbidden).await.is_err());
        let again = retired.rewrap_credentials_async(now()).await.unwrap();
        assert_eq!((again.resealed, again.pending), (0, 0), "{again:?}");
        assert_eq!(row(&backing).await.meta.revision, after.meta.revision);
    }

    #[tokio::test]
    async fn key_rotation_works_without_allowing_ordinary_live_secret_replacement() {
        rewrap(false).await;
    }

    #[tokio::test]
    async fn legacy_plaintext_is_sealed_without_allowing_ordinary_live_secret_replacement() {
        rewrap(true).await;
    }

    #[tokio::test]
    async fn racing_rewraps_apply_once_and_stale_replay_cannot_increment_revision() {
        let store = crate::real_store::core().await;
        mint(&node(store.clone(), 1, None).await).await;
        let expected = row(&store).await;
        let replacement = keys(2, Some(1))
            .seal(&expected.meta, b"replacement")
            .unwrap();
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let workers: Vec<_> = (0..2)
            .map(|_| {
                let (store, expected, replacement, barrier) = (
                    store.clone(),
                    expected.clone(),
                    replacement.clone(),
                    barrier.clone(),
                );
                tokio::spawn(async move {
                    barrier.wait().await;
                    store
                        .identity()
                        .rewrap_credential(&expected, &replacement)
                        .await
                        .unwrap()
                })
            })
            .collect();
        barrier.wait().await;
        let mut applied = 0;
        for worker in workers {
            applied += usize::from(worker.await.unwrap());
        }
        assert_eq!(applied, 1);
        let after = row(&store).await;
        assert_eq!(after.secret.as_str(), replacement);
        let mut meta = after.meta.clone();
        meta.revision = expected.meta.revision;
        assert_eq!(
            meta, expected.meta,
            "CAS only changes envelope and store revision"
        );
        assert!(!store
            .identity()
            .rewrap_credential(&expected, &replacement)
            .await
            .unwrap());
        assert_eq!(row(&store).await, after, "replay makes no write");
    }

    #[tokio::test]
    async fn rewrap_cannot_resurrect_a_revoked_or_deleted_snapshot() {
        for delete in [false, true] {
            let store = crate::real_store::core().await;
            mint(&node(store.clone(), 1, None).await).await;
            let expected = row(&store).await;
            let replacement = keys(2, Some(1))
                .seal(&expected.meta, b"replacement")
                .unwrap();
            if delete {
                store
                    .identity()
                    .delete_key(&expected.meta.key_id)
                    .await
                    .unwrap();
            } else {
                store
                    .identity()
                    .revoke_credential(&expected.meta.id, "retired")
                    .await
                    .unwrap();
            }
            let before = store.identity().list_credentials_since(0).await.unwrap();
            assert!(!store
                .identity()
                .rewrap_credential(&expected, &replacement)
                .await
                .unwrap());
            assert_eq!(
                store.identity().list_credentials_since(0).await.unwrap(),
                before
            );
        }
    }
}

/// SA-16 (2A-sec CHANGE c1): the boot's re-seal pass is the one kernel function that arms the
/// refusal, and boot calls it. Over a memory store: the pass re-seals the legacy plain row, and a
/// plain row planted after it is refused (counted, never used). An unkeyed node's boot pass arms
/// nothing: keys installed later still read plain.
#[tokio::test]
async fn the_boot_reseal_pass_reseals_a_legacy_row_then_refuses_a_planted_one() {
    let (store, public_id, secret) = legacy_store().await;
    let g = node(store.clone(), 1, None).await;
    g.refresh_async().await.unwrap();
    assert_eq!(read(&g, &public_id), (secret.clone(), true));

    let pass = g.boot_rewrap_credentials_async(now()).await.unwrap();
    assert_eq!((pass.resealed, pass.pending), (1, 0), "{pass:?}");
    let sealed = row(&store).await;
    assert_eq!(kid_of(&sealed.secret), keys(1, None).kid());
    assert_eq!(read(&g, &public_id), (secret.clone(), true));

    // A store writer plants a second credential of the same key, in the clear.
    let mut planted = sealed.clone();
    planted.meta.id = "cred_planted".to_string();
    planted.meta.public_id = "AKIA_PLANTED".to_string();
    planted.meta.slot = 1;
    planted.secret = "v1:plain:planted-by-a-store-writer".to_string().into();
    store.identity().put_credential(&planted).await.unwrap();
    g.refresh_async().await.unwrap();
    let counted = Counted::default();
    let refused = metrics::with_local_recorder(&counted, || read(&g, "AKIA_PLANTED"));
    assert_eq!(
        refused,
        (String::new(), false),
        "a planted plain row authenticated"
    );
    assert_eq!(
        counted.get("busbar_credential_at_rest_plain_refused_total{}"),
        1
    );
    assert_eq!(read(&g, &public_id), (secret.clone(), true));

    // A later (reload) pass does not seal the planted value either.
    let again = g.rewrap_credentials_async(now()).await.unwrap();
    assert_eq!(again.resealed, 0, "{again:?}");

    // An unkeyed boot pass arms nothing.
    let (store, public_id, secret) = legacy_store().await;
    let unkeyed = GovState::new_with_core(store, None, None).await.unwrap();
    unkeyed.boot_rewrap_credentials_async(now()).await.unwrap();
    unkeyed.set_at_rest_keys(Some(keys(1, None)));
    unkeyed.refresh_async().await.unwrap();
    assert_eq!(read(&unkeyed, &public_id), (secret, true));
}

/// The 1.5.5 -> 1.6 upgrade path across restarts (F3 SECAUDIT U1): a store no keyed boot pass ever
/// completed over (here an unkeyed node booted over it first) still has its legacy `v1:plain:` row
/// re-sealed by the first keyed boot, and the row authenticates after it and after a restart.
#[tokio::test]
async fn the_first_keyed_boot_over_a_store_reseals_its_legacy_row_after_an_unkeyed_boot() {
    let (store, public_id, secret) = legacy_store().await;
    let unkeyed = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    unkeyed.boot_rewrap_credentials_async(now()).await.unwrap();
    assert!(is_plain(&row(&store).await.secret));
    drop(unkeyed);

    let first = node(store.clone(), 1, None).await;
    first.refresh_async().await.unwrap();
    let pass = first.boot_rewrap_credentials_async(now()).await.unwrap();
    assert_eq!((pass.resealed, pass.pending), (1, 0), "{pass:?}");
    assert_eq!(kid_of(&row(&store).await.secret), keys(1, None).kid());
    assert_eq!(read(&first, &public_id), (secret.clone(), true));
    drop(first);

    let restarted = node(store.clone(), 1, None).await;
    let again = restarted
        .boot_rewrap_credentials_async(now())
        .await
        .unwrap();
    assert_eq!((again.resealed, again.pending), (0, 0), "{again:?}");
    restarted.refresh_async().await.unwrap();
    assert_eq!(read(&restarted, &public_id), (secret, true));
}

/// The at-rest marker's schema and its plain refusal record's key (F3 SECAUDIT U1).
const MARKER: &str = "busbar.at_rest_kid.v1";
const REFUSAL_KEY: &[u8] = b"plain_refused";

fn marker_records(
    store: &Arc<crate::persistence::facade::CoreStore>,
) -> crate::persistence::boot_identity::BootRecords {
    crate::persistence::boot_identity::BootRecords::new(store.clone(), &[MARKER]).unwrap()
}

/// The store's plain refusal record, as stored.
async fn refusal_record(store: &Arc<crate::persistence::facade::CoreStore>) -> Option<Vec<u8>> {
    marker_records(store)
        .records
        .get(MARKER, REFUSAL_KEY)
        .await
        .unwrap()
        .map(|value| value.expose(&crate::seal::lend()).clone())
}

/// Write `bytes` as the store's plain refusal record.
async fn put_refusal_record(store: &Arc<crate::persistence::facade::CoreStore>, bytes: &[u8]) {
    use crate::persistence::scoped::{Expected, Mutation, Predicate};
    let applied = marker_records(store)
        .decide(
            vec![Predicate {
                schema: MARKER.into(),
                key: REFUSAL_KEY.to_vec(),
                expected: Expected::Absent,
            }],
            vec![Mutation::Put {
                schema: MARKER.into(),
                key: REFUSAL_KEY.to_vec(),
                value: busbar_contract::Secret::new(bytes.to_vec()),
            }],
        )
        .await
        .unwrap();
    assert!(applied);
}

/// A store writer plants credential `n` of `like`'s key in the clear; its public id.
async fn plant(
    store: &crate::persistence::facade::CoreStore,
    like: &CredentialSecret,
    n: u8,
) -> String {
    let mut planted = like.clone();
    planted.meta.id = format!("cred_planted_{n}");
    planted.meta.public_id = format!("AKIA_PLANTED_{n}");
    // The key's other slot (a key holds two, 0 and 1): the store refuses any other.
    planted.meta.slot = 1 - like.meta.slot;
    planted.secret = format!("v1:plain:planted-by-a-store-writer-{n}").into();
    store.identity().put_credential(&planted).await.unwrap();
    planted.meta.public_id.clone()
}

/// Whether planted credential `n` is still stored in the clear.
async fn planted_is_plain(store: &crate::persistence::facade::CoreStore, n: u8) -> bool {
    let id = format!("cred_planted_{n}");
    let rows = store.identity().list_credentials_since(0).await.unwrap();
    let row = rows
        .iter()
        .find(|r| r.meta.id == id)
        .expect("the planted row");
    is_plain(&row.secret)
}

/// F3 SECAUDIT U1 (docs/security/1.6.0-security-posture.md §5): the plain refusal survives a
/// restart. A keyed node's boot pass completed over the store; a store writer then plants a
/// `v1:plain:` row and the node restarts (a fresh runtime over the same store). The restarted
/// node's boot pass does not take the planted row for a legacy one: it is not re-sealed, it stays
/// plain, and reading it is refused (BUSBAR-8039, counted) while the sealed row still authenticates.
#[tokio::test]
async fn a_restarted_keyed_node_refuses_and_never_reseals_a_plain_row_planted_after_its_pass() {
    let (store, public_id, secret) = legacy_store().await;
    let first = node(store.clone(), 1, None).await;
    let pass = first.boot_rewrap_credentials_async(now()).await.unwrap();
    assert_eq!((pass.resealed, pass.pending), (1, 0), "{pass:?}");
    let sealed = row(&store).await;
    drop(first);
    let planted = plant(&store, &sealed, 1).await;

    let restarted = node(store.clone(), 1, None).await;
    let pass = restarted
        .boot_rewrap_credentials_async(now())
        .await
        .unwrap();
    assert_eq!(pass.resealed, 0, "the planted row was re-sealed: {pass:?}");
    assert!(
        planted_is_plain(&store, 1).await,
        "the planted row was sealed"
    );

    restarted.refresh_async().await.unwrap();
    let counted = Counted::default();
    let refused = metrics::with_local_recorder(&counted, || read(&restarted, &planted));
    assert_eq!(
        refused,
        (String::new(), false),
        "a plain row planted before the restart authenticated"
    );
    assert_eq!(
        counted.get("busbar_credential_at_rest_plain_refused_total{}"),
        1,
        "the refusal is counted"
    );
    assert_eq!(read(&restarted, &public_id), (secret, true));
}

/// F3 SECAUDIT U1: a store a keyed node ran over before (a sealed row) but with no refusal record
/// (an older 1.6 build wrote none, or the record was removed) is not taken for a 1.5.5 store: the
/// boot refuses a planted plain row from its start, never re-seals it, and records the refusal.
#[tokio::test]
async fn a_keyed_store_with_no_refusal_record_refuses_a_planted_row_at_boot() {
    let store = crate::real_store::core().await;
    let (public_id, secret) = mint(&node(store.clone(), 1, None).await).await;
    let sealed = row(&store).await;
    let planted = plant(&store, &sealed, 2).await;

    let restarted = node(store.clone(), 1, None).await;
    let pass = restarted
        .boot_rewrap_credentials_async(now())
        .await
        .unwrap();
    assert_eq!(pass.resealed, 0, "the planted row was re-sealed: {pass:?}");
    assert!(
        planted_is_plain(&store, 2).await,
        "the planted row was sealed"
    );
    restarted.refresh_async().await.unwrap();
    assert_eq!(read(&restarted, &planted), (String::new(), false));
    assert_eq!(read(&restarted, &public_id), (secret, true));
    assert!(
        refusal_record(&store).await.is_some(),
        "the refusal is recorded"
    );
}

/// F3 SECAUDIT U1: a reload reads the store's recorded refusal before its pass. A node booted with
/// no signing key decides nothing; when a reload installs the key, a row planted after another
/// node's completed boot pass is refused and not re-sealed.
#[tokio::test]
async fn a_reload_adopts_the_refusal_the_store_recorded() {
    let (store, public_id, secret) = legacy_store().await;
    let first = node(store.clone(), 1, None).await;
    let pass = first.boot_rewrap_credentials_async(now()).await.unwrap();
    assert_eq!((pass.resealed, pass.pending), (1, 0), "{pass:?}");
    let sealed = row(&store).await;
    drop(first);
    let planted = plant(&store, &sealed, 3).await;

    let reloaded = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    reloaded.boot_rewrap_credentials_async(now()).await.unwrap();
    reloaded.set_at_rest_keys(Some(keys(1, None)));
    let pass = reloaded.rewrap_credentials_async(now()).await.unwrap();
    assert_eq!(
        pass.resealed, 0,
        "the reload re-sealed the planted row: {pass:?}"
    );
    assert!(
        planted_is_plain(&store, 3).await,
        "the planted row was sealed"
    );
    reloaded.refresh_async().await.unwrap();
    assert_eq!(read(&reloaded, &planted), (String::new(), false));
    assert_eq!(read(&reloaded, &public_id), (secret, true));
}

/// F3 SECAUDIT U1: a refusal record that cannot be read (here malformed) fails closed. The boot
/// refuses plain, re-seals nothing, and writes no record over it.
#[tokio::test]
async fn an_unreadable_refusal_record_refuses_plain_and_reseals_nothing() {
    let (store, public_id, _) = legacy_store().await;
    put_refusal_record(&store, b"not-a-time").await;
    let g = node(store.clone(), 1, None).await;
    let pass = g.boot_rewrap_credentials_async(now()).await.unwrap();
    assert_eq!(pass.resealed, 0, "{pass:?}");
    assert!(
        is_plain(&row(&store).await.secret),
        "the plain row was sealed"
    );
    g.refresh_async().await.unwrap();
    let counted = Counted::default();
    let refused = metrics::with_local_recorder(&counted, || read(&g, &public_id));
    assert_eq!(refused, (String::new(), false));
    assert_eq!(
        counted.get("busbar_credential_at_rest_plain_refused_total{}"),
        1
    );
    assert_eq!(
        refusal_record(&store).await.as_deref(),
        Some(&b"not-a-time"[..]),
        "nothing is recorded over it"
    );
}

/// F3 SECAUDIT U1: a refusal record whose write failed. The boot that completed its pass refuses
/// plain for its life; the next boot refuses a row planted in between (the store holds sealed
/// state), does not re-seal it, and writes the record.
#[tokio::test]
async fn a_refusal_record_that_was_not_written_is_written_by_the_next_boot() {
    let (store, _, _) = legacy_store().await;
    marker::fault::REFUSE_WRITES.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = node(store.clone(), 1, None).await;
    let pass = first.boot_rewrap_credentials_async(now()).await;
    marker::fault::REFUSE_WRITES.store(false, std::sync::atomic::Ordering::SeqCst);
    let pass = pass.unwrap();
    assert_eq!((pass.resealed, pass.pending), (1, 0), "{pass:?}");
    assert_eq!(refusal_record(&store).await, None, "the write was refused");
    let sealed = row(&store).await;
    let planted = plant(&store, &sealed, 4).await;
    first.refresh_async().await.unwrap();
    assert_eq!(read(&first, &planted), (String::new(), false));
    drop(first);

    let restarted = node(store.clone(), 1, None).await;
    let pass = restarted
        .boot_rewrap_credentials_async(now())
        .await
        .unwrap();
    assert_eq!(pass.resealed, 0, "the planted row was re-sealed: {pass:?}");
    assert!(
        planted_is_plain(&store, 4).await,
        "the planted row was sealed"
    );
    assert!(
        refusal_record(&store).await.is_some(),
        "the next boot wrote the record"
    );
}

/// F3 SECAUDIT U1 (review): the plain refusal is never decided from a marker that only names a key.
/// A first keyed boot that named its key (`name_before_sealing`) and stopped before its pass sealed
/// anything leaves a store with no sealed state: the next keyed boot still re-seals its legacy rows.
#[tokio::test]
async fn a_store_named_by_an_interrupted_first_keyed_boot_still_reseals_its_legacy_rows() {
    let (store, public_id, secret) = legacy_store().await;
    let kid = keys(1, None).kid().to_string();
    marker::AtRestMarker::new(store.clone())
        .unwrap()
        .name_before_sealing(&[kid])
        .await
        .unwrap();
    let g = node(store.clone(), 1, None).await;
    g.refresh_async().await.unwrap();
    let pass = g.boot_rewrap_credentials_async(now()).await.unwrap();
    assert_eq!((pass.resealed, pass.pending), (1, 0), "{pass:?}");
    assert_eq!(kid_of(&row(&store).await.secret), keys(1, None).kid());
    assert_eq!(read(&g, &public_id), (secret, true));
}

/// F3 SECAUDIT U1 (review): the reload that first installs keys on a node booted without them
/// checks the store as a boot does. A keyed node sealed state here but no record exists: a row
/// planted in the clear is refused and not re-sealed by that reload, and the record is written.
#[tokio::test]
async fn the_first_keyed_reload_refuses_plain_over_a_store_holding_sealed_state() {
    let store = crate::real_store::core().await;
    let (public_id, secret) = mint(&node(store.clone(), 1, None).await).await;
    let sealed = row(&store).await;
    let planted = plant(&store, &sealed, 5).await;

    let reloaded = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    reloaded.boot_rewrap_credentials_async(now()).await.unwrap();
    reloaded.set_at_rest_keys(Some(keys(1, None)));
    let pass = reloaded.rewrap_credentials_async(now()).await.unwrap();
    assert_eq!(
        pass.resealed, 0,
        "the reload re-sealed the planted row: {pass:?}"
    );
    assert!(
        planted_is_plain(&store, 5).await,
        "the planted row was sealed"
    );
    reloaded.refresh_async().await.unwrap();
    assert_eq!(read(&reloaded, &planted), (String::new(), false));
    assert_eq!(read(&reloaded, &public_id), (secret, true));
    assert!(
        refusal_record(&store).await.is_some(),
        "the refusal is recorded"
    );
}

/// A refused kid (or planted-plain credential id) is remembered and reported once, for at most 64 distinct
/// values per process: the 64th is admitted, the 65th is not.
#[test]
fn refused_kids_cap_admits_n_and_refuses_n_plus_one() {
    assert_eq!(REFUSED_KIDS_CAP, 64);
    let seen = Mutex::new(BTreeSet::new());
    let first = |kid: &str| {
        crate::cold::governance::runtime::at_rest_refused_kid(&seen, REFUSED_KIDS_CAP, kid)
    };
    for i in 0..64 {
        assert!(first(&format!("kid-{i}")), "kid {i} is within the cap");
    }
    assert!(!first("kid-64"), "the 65th distinct kid is refused");
    assert!(!first("kid-0"), "a kid already seen is not reported again");
    assert_eq!(seen.lock().unwrap().len(), 64);

    // The production paths: 70 distinct refusals leave exactly 64 remembered, whatever else ran in the process.
    let k = keys(7, None);
    for i in 0..70 {
        let m = meta(&format!("cred_{i}"), "AKIA1");
        assert!(open(Some(&k), &m, &format!("v1:aead:cap-kid-{i}:AAAA")).is_none());
    }
    assert_eq!(REFUSED_KIDS.lock().unwrap().len(), 64);
    k.refuse_plain();
    for i in 0..70 {
        let m = meta(&format!("cap_plain_{i}"), "AKIA1");
        assert!(open(Some(&k), &m, "v1:plain:planted").is_none());
    }
    assert_eq!(REFUSED_PLAIN.lock().unwrap().len(), 64);
}

/// The text of every tracing event the thread logged, `name=value` per field.
#[derive(Clone, Default)]
struct Logged(Arc<Mutex<String>>);

struct LoggedFields<'a>(&'a mut String);

impl tracing::field::Visit for LoggedFields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={:?}", field.name(), value);
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Logged {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut line = String::new();
        event.record(&mut LoggedFields(&mut line));
        let mut all = self.0.lock().unwrap();
        all.push_str(&line);
        all.push('\n');
    }
}

fn logging() -> (Logged, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt as _;
    let logged = Logged::default();
    let guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(logged.clone()));
    (logged, guard)
}

#[test]
fn a_credential_sealed_under_an_unknown_key_logs_busbar_8023() {
    let (logged, _guard) = logging();
    let m = meta("cred_8023", "AKIA1");
    let k = keys(7, None);
    assert!(!logged.0.lock().unwrap().contains("BUSBAR-8023"));
    assert!(open(Some(&k), &m, "v1:aead:kid-8023-unique:AAAA").is_none());
    let text = logged.0.lock().unwrap().clone();
    assert!(text.contains("diag=BUSBAR-8023"), "{text}");
    assert!(text.contains("kid-8023-unique"), "{text}");
}

#[test]
fn a_plain_credential_opens_and_logs_busbar_8025_once() {
    let (logged, _guard) = logging();
    LEGACY_WARNED.store(false, Ordering::Relaxed);
    let m = meta("cred_8025", "AKIA1");
    assert!(!logged.0.lock().unwrap().contains("BUSBAR-8025"));
    assert_eq!(open(None, &m, "v1:plain:legacy").as_deref(), Some("legacy"));
    assert_eq!(open(None, &m, "v1:plain:legacy").as_deref(), Some("legacy"));
    let text = logged.0.lock().unwrap().clone();
    assert_eq!(text.matches("diag=BUSBAR-8025").count(), 1, "{text}");
}

#[test]
fn a_plain_credential_refused_by_keys_that_refuse_plain_logs_busbar_8039() {
    let (logged, _guard) = logging();
    let m = meta("cred_8039_unique", "AKIA1");
    let k = keys(7, None);
    k.refuse_plain();
    assert!(!logged.0.lock().unwrap().contains("BUSBAR-8039"));
    assert!(open(Some(&k), &m, "v1:plain:planted").is_none());
    let text = logged.0.lock().unwrap().clone();
    assert!(text.contains("diag=BUSBAR-8039"), "{text}");
    assert!(text.contains("cred_8039_unique"), "{text}");
}

/// THREAT_MODEL.md:315-316: a missing at-rest key refuses the mint. A node with a signing key but
/// no at-rest keys refuses to mint a recoverable credential with `NO_KEY_REFUSAL`, before anything
/// is written: no credential row and no key row reach the store.
#[tokio::test]
async fn a_node_without_at_rest_keys_refuses_a_recoverable_mint_and_writes_nothing() {
    let store = crate::real_store::core().await;
    let g = signing_gov(store.clone(), 7).await;
    g.set_at_rest_keys(None);
    assert!(!g.at_rest_enabled());
    let keys_before = store.identity().list_keys().await.unwrap().len();
    let creds_before = store
        .identity()
        .list_credentials_since(0)
        .await
        .unwrap()
        .len();

    let refused = try_mint(&g)
        .await
        .expect_err("minted without an at-rest key");
    assert_eq!(refused.0, NO_KEY_REFUSAL, "{refused}");

    assert_eq!(
        store
            .identity()
            .list_credentials_since(0)
            .await
            .unwrap()
            .len(),
        creds_before,
        "a credential row was written"
    );
    assert_eq!(creds_before, 0);
    assert_eq!(
        store.identity().list_keys().await.unwrap().len(),
        keys_before,
        "a key row was written"
    );
}

/// What `f` logs on this thread, at every level, as the node's own formatter writes it.
fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone, Default)]
    struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let sink = Sink::default();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let out = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        f()
    });
    let text = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

#[tokio::test]
async fn the_credential_at_rest_legacy_plain_diagnostic_is_logged_with_busbar_8025() {
    let (store, public_id, secret) = legacy_store().await;
    let g = node(store.clone(), 1, None).await;
    g.refresh_async().await.unwrap();
    let (got, text) = logged(|| read(&g, &public_id));
    assert_eq!(got, (secret, true), "the legacy row still authenticates");
    assert_eq!(text.matches("diag=BUSBAR-8025").count(), 1, "{text:?}");
    assert!(text.contains("WARN"), "{text:?}");
}

#[tokio::test]
async fn the_credential_at_rest_plain_refused_diagnostic_is_logged_with_busbar_8039() {
    let (store, public_id, _) = legacy_store().await;
    let g = node(store.clone(), 1, None).await;
    g.refresh_async().await.unwrap();
    g.refuse_plain_at_rest();
    let (got, text) = logged(|| read(&g, &public_id));
    assert_eq!(
        got,
        (String::new(), false),
        "a planted plain row authenticated"
    );
    assert_eq!(text.matches("diag=BUSBAR-8039").count(), 1, "{text:?}");
    let (_, again) = logged(|| read(&g, &public_id));
    assert!(
        !again.contains("diag=BUSBAR-8039"),
        "reported once per credential: {again:?}"
    );
}

#[tokio::test]
async fn a_row_sealed_under_an_unknown_key_does_not_authenticate_and_logs_busbar_8023() {
    let store = crate::real_store::core().await;
    let (public_id, secret) = mint(&node(store.clone(), 1, None).await).await;
    let stranger = node(store.clone(), 3, Some(4)).await;
    let (got, text) = logged(|| read(&stranger, &public_id));
    assert!(!got.1, "the row does not authenticate");
    assert_ne!(got.0, secret);
    assert_eq!(text.matches("diag=BUSBAR-8023").count(), 1, "{text:?}");
    assert!(text.contains(keys(1, None).kid()), "{text:?}");
}

/// A store whose commits are refused while `down` is set; its reads and scans still answer, so a
/// boot reads its at-rest marker and finds the store holds no sealed state, then cannot re-seal.
struct Outage {
    inner: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    down: std::sync::atomic::AtomicBool,
}

impl busbar_contract::persistence::PersistenceBackend for Outage {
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
        Box::pin(async move {
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(busbar_contract::persistence::Failure::Refused);
            }
            self.inner.commit(candidate, key).await
        })
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.inner.clock(dataset)
    }
}

/// BUSBAR-8024: a boot re-seal pass that does not complete (its re-seal write is refused) over a
/// store it read as holding no sealed state and no refusal record (a 1.5.5 upgrade) says so once,
/// and the node keeps accepting a credential stored in the clear until its next boot. A marker
/// that cannot be read is a different case: it refuses plain (F3 SECAUDIT U1, fail closed).
#[tokio::test]
async fn a_boot_rewrap_pass_that_does_not_complete_warns_busbar_8024_once_and_keeps_plain() {
    let (legacy, public_id, secret) = legacy_store().await;
    let rows = legacy.identity().list_credentials_since(0).await.unwrap();
    let key = legacy
        .identity()
        .get_key(&rows[0].meta.key_id)
        .await
        .unwrap()
        .unwrap();
    let outage = Arc::new(Outage {
        inner: crate::real_store::native_backend().await,
        down: std::sync::atomic::AtomicBool::new(false),
    });
    let store = crate::real_store::core_over(outage.clone()).await;
    store.identity().put_key(&key).await.unwrap();
    store.identity().put_credential(&rows[0]).await.unwrap();
    let g = node(store.clone(), 1, None).await;
    g.refresh_async().await.unwrap();
    outage.down.store(true, std::sync::atomic::Ordering::SeqCst);
    let (_guard, said) = {
        let said = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let writer = said.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || Sink(writer.clone()))
            .with_target(false)
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        (guard, said)
    };
    let pass = g.boot_rewrap_credentials_async(now()).await;
    assert!(pass.is_err(), "the pass did not complete: {pass:?}");
    let text = String::from_utf8(said.lock().unwrap().clone()).unwrap();
    assert_eq!(text.matches("diag=BUSBAR-8024").count(), 1, "{text:?}");
    assert!(text.contains("WARN"), "{text:?}");
    assert_eq!(
        read(&g, &public_id),
        (secret, true),
        "the credential stored in the clear is still accepted"
    );
}

/// A store whose reads answer `Unavailable` while `down` is set; its scans and commits still answer.
struct ReadOutage {
    inner: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    down: std::sync::atomic::AtomicBool,
}

impl busbar_contract::persistence::PersistenceBackend for ReadOutage {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.inner.info()
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        Box::pin(async move {
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(busbar_contract::persistence::Failure::Unavailable);
            }
            self.inner.read(request).await
        })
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

/// F3 SECAUDIT U1 (`identity_runtime` `plain_refusal_decided`): an at-rest marker whose store read
/// answers `Unavailable` fails closed, like a malformed record. Over a 1.5.5 store (one legacy
/// plain row, no sealed state, no record) the boot re-seals nothing, the row stays plain, reading it
/// is refused, and no refusal record is written.
#[tokio::test]
async fn an_unavailable_marker_read_refuses_plain_and_records_nothing() {
    let (legacy, public_id, _) = legacy_store().await;
    let rows = legacy.identity().list_credentials_since(0).await.unwrap();
    let key = legacy
        .identity()
        .get_key(&rows[0].meta.key_id)
        .await
        .unwrap()
        .unwrap();
    let outage = Arc::new(ReadOutage {
        inner: crate::real_store::native_backend().await,
        down: std::sync::atomic::AtomicBool::new(false),
    });
    let store = crate::real_store::core_over(outage.clone()).await;
    store.identity().put_key(&key).await.unwrap();
    store.identity().put_credential(&rows[0]).await.unwrap();
    let g = node(store.clone(), 1, None).await;
    outage.down.store(true, std::sync::atomic::Ordering::SeqCst);
    let pass = g.boot_rewrap_credentials_async(now()).await;
    outage
        .down
        .store(false, std::sync::atomic::Ordering::SeqCst);
    if let Ok(pass) = &pass {
        assert_eq!(pass.resealed, 0, "{pass:?}");
    }
    assert!(
        is_plain(&row(&store).await.secret),
        "the plain row was sealed"
    );
    g.refresh_async().await.unwrap();
    let counted = Counted::default();
    let refused = metrics::with_local_recorder(&counted, || read(&g, &public_id));
    assert_eq!(refused, (String::new(), false));
    assert_eq!(
        counted.get("busbar_credential_at_rest_plain_refused_total{}"),
        1
    );
    assert_eq!(refusal_record(&store).await, None, "nothing is recorded");
}

/// The credential row `public_id` names, as stored.
async fn row_of(
    store: &crate::persistence::facade::CoreStore,
    public_id: &str,
) -> CredentialSecret {
    store
        .identity()
        .list_credentials_since(0)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.meta.public_id == public_id)
        .expect("the credential row")
}

/// docs/security/1.6.0-security-posture.md:183-185, the RELOAD half: "A legacy `v1:plain:` row
/// written before 1.6.0 is still read (with a warning) and is re-sealed at the next boot or reload
/// with a signing key configured". A node boots over a 1.5.5 store with no signing key: the row is
/// read, BUSBAR-8025 is logged once however often it is read. A kept reload then installs the key
/// as the build path does (appbuild.rs, the reload's credential rotation: the store's refusal is
/// adopted BEFORE the keys are installed, then the reload's re-wrap pass runs): the pass re-seals the
/// row under the key, it still authenticates, and no second BUSBAR-8025 is logged.
#[tokio::test]
async fn a_legacy_plain_row_is_read_with_busbar_8025_once_and_resealed_at_a_kept_reload() {
    let (store, public_id, secret) = legacy_store().await;
    let booted = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    booted.boot_rewrap_credentials_async(now()).await.unwrap();
    booted.refresh_async().await.unwrap();
    let (logged, _guard) = logging();
    LEGACY_WARNED.store(false, Ordering::Relaxed);
    assert_eq!(read(&booted, &public_id), (secret.clone(), true));
    assert_eq!(read(&booted, &public_id), (secret.clone(), true));
    let text = logged.0.lock().unwrap().clone();
    assert_eq!(
        text.matches("diag=BUSBAR-8025").count(),
        1,
        "the legacy row is read with one warning: {text}"
    );
    assert!(
        is_plain(&row(&store).await.secret),
        "nothing re-sealed it before the reload"
    );

    // The kept reload that configures the signing key: adopt the store's refusal, install, re-wrap.
    booted.adopt_plain_refusal_async(now()).await;
    booted.set_at_rest_keys(Some(keys(1, None)));
    let pass = booted.rewrap_credentials_async(now()).await.unwrap();
    assert_eq!(
        (pass.resealed, pass.pending),
        (1, 0),
        "the reload's pass re-seals the legacy row: {pass:?}"
    );
    let sealed = row(&store).await;
    assert_eq!(kid_of(&sealed.secret), keys(1, None).kid());
    assert!(
        !sealed.secret.contains(&secret),
        "the stored row holds the plaintext"
    );
    booted.refresh_async().await.unwrap();
    assert_eq!(read(&booted, &public_id), (secret, true));
    let text = logged.0.lock().unwrap().clone();
    assert_eq!(
        text.matches("diag=BUSBAR-8025").count(),
        1,
        "no second legacy warning after the reload: {text}"
    );
}

/// docs/security/1.6.0-security-posture.md:185-191, the RELOAD half: once a keyed node's boot
/// re-seal pass has completed, a `v1:plain:` row it reads is refused and never used (BUSBAR-8039,
/// counted in `busbar_credential_at_rest_plain_refused_total`), and no later re-wrap pass re-seals
/// it; "it survives a restart and a reload", and "a reload behaves like a boot: it reads the record
/// before it installs its keys". A keyed node's boot pass completes; a store writer then plants a
/// plain row; a kept reload rotates the key as the build path does (the store's refusal adopted
/// BEFORE the new keys are installed, then the reload's re-wrap pass): the pass re-seals the
/// node's own row under the new key and leaves the planted row plain, and reading it is refused,
/// logged and counted while the node's own row still authenticates.
#[tokio::test]
async fn a_plain_row_planted_before_a_reload_is_refused_and_never_resealed_by_the_reload_pass() {
    let (store, public_id, secret) = legacy_store().await;
    let g = node(store.clone(), 1, None).await;
    let pass = g.boot_rewrap_credentials_async(now()).await.unwrap();
    assert_eq!((pass.resealed, pass.pending), (1, 0), "{pass:?}");
    let sealed = row(&store).await;
    let planted = plant(&store, &sealed, 5).await;
    // Every line from here on, so a refusal logged during the reload pass is seen too.
    let (logged, _guard) = logging();

    // The kept reload that rotates the signing key: adopt the store's refusal, install, re-wrap.
    g.adopt_plain_refusal_async(now()).await;
    g.set_at_rest_keys(Some(keys(2, Some(1))));
    let pass = g.rewrap_credentials_async(now()).await.unwrap();
    assert_eq!(
        (pass.resealed, pass.pending),
        (1, 0),
        "the reload re-seals the node's own row alone: {pass:?}"
    );
    assert!(
        planted_is_plain(&store, 5).await,
        "the reload's pass sealed the planted row"
    );
    assert_eq!(
        kid_of(&row_of(&store, &public_id).await.secret),
        keys(2, None).kid(),
        "the node's own row is re-sealed under the reloaded key"
    );

    g.refresh_async().await.unwrap();
    let counted = Counted::default();
    let refused = metrics::with_local_recorder(&counted, || read(&g, &planted));
    assert_eq!(
        refused,
        (String::new(), false),
        "a plain row planted before the reload authenticated"
    );
    assert_eq!(
        counted.get("busbar_credential_at_rest_plain_refused_total{}"),
        1,
        "the refusal is counted"
    );
    let text = logged.0.lock().unwrap().clone();
    assert!(
        text.contains("diag=BUSBAR-8039"),
        "the refusal is logged (BUSBAR-8039): {text}"
    );
    assert_eq!(read(&g, &public_id), (secret, true));

    // A second reload pass leaves it plain too.
    let again = g.rewrap_credentials_async(now()).await.unwrap();
    assert_eq!(again.resealed, 0, "{again:?}");
    assert!(planted_is_plain(&store, 5).await);
}
