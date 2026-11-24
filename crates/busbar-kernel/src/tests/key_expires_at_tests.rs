// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::governance::signing::{TokenSigner, DEFAULT_KID};
use crate::governance::{GovState, NewKeySpec};
use std::sync::Arc;

const NOW: u64 = 1_700_000_000;

const TOKEN_EXP: u64 = NOW + 3_600;

const ROW_EXPIRED_AT: u64 = NOW - 30 * 86_400;

async fn gov_and_store() -> (Arc<GovState>, Arc<crate::persistence::facade::CoreStore>) {
    let store = crate::real_store::core().await;
    let signer = TokenSigner::from_secret_bytes(&[5u8; 32], DEFAULT_KID);
    let gov = Arc::new(
        GovState::new_with_core(store.clone(), Some("admintok".into()), Some(signer))
            .await
            .expect("gov"),
    );
    (gov, store)
}

async fn mint_then_expire_the_row(
    gov: &GovState,
    store: &crate::persistence::facade::CoreStore,
    pools: Option<Vec<&str>>,
    mint_now: u64,
    token_exp: u64,
    row_expired_at: u64,
) -> String {
    let spec = NewKeySpec {
        name: "long-lived".into(),
        plane_scopes: pools.map(|p| {
            p.into_iter()
                .map(|pool| busbar_contract::records::ScopeRef::of("pool", pool))
                .collect()
        }),
        group: None,
        labels: Default::default(),
        ..Default::default()
    };
    let (binding, token) = gov
        .mint_signed_async(spec, token_exp, mint_now)
        .await
        .expect("mint");
    let mut row = store
        .identity()
        .get_key(&binding.id)
        .await
        .expect("store read")
        .expect("the minted row");
    assert_eq!(
        row.expires_at, None,
        "mint never stamps expires_at; it is a stored field nothing in the engine writes"
    );
    row.expires_at = Some(row_expired_at);
    store
        .identity()
        .put_key(&row)
        .await
        .expect("rewrite the row");
    gov.refresh_async().await.expect("reload caches");
    token.expose(&crate::seal::lend()).clone()
}

#[tokio::test]
async fn a_key_row_whose_expires_at_is_in_the_past_is_refused() {
    let (gov, store) = gov_and_store().await;
    let token = mint_then_expire_the_row(&gov, &store, None, NOW, TOKEN_EXP, ROW_EXPIRED_AT).await;

    let (verdict, log) = capture(|| gov.verify_token(&token, NOW, None));
    assert!(
        verdict.is_none(),
        "a key row whose expires_at is in the past must refuse the token"
    );
    assert!(
        log.text()
            .contains("signed-token rejected: the key row's expires_at has passed"),
        "the refusal is recorded like every other signed-token refusal; got: {}",
        log.text()
    );

    let row = gov
        .lookup_by_sub(&key_id_of(&gov, &store).await)
        .expect("the binding stays resolvable for the admin views");
    assert_eq!(
        row.expires_at,
        Some(ROW_EXPIRED_AT),
        "the stored expires_at is kept, so the admin views keep showing it"
    );
    assert!(
        row.enabled,
        "the row stays enabled; expiry is not a disable"
    );

    assert!(
        gov.verify_token(&token, TOKEN_EXP + 1, None).is_none(),
        "the token's own exp stays enforced"
    );
}

#[tokio::test]
async fn a_key_row_expires_at_its_own_second() {
    let (gov, store) = gov_and_store().await;
    let token = mint_then_expire_the_row(&gov, &store, None, NOW - 10, TOKEN_EXP, NOW).await;

    assert!(
        gov.verify_token(&token, NOW - 1, None).is_some(),
        "one second before the row's expires_at the key still admits"
    );
    assert!(
        gov.verify_token(&token, NOW, None).is_none(),
        "at the row's expires_at the key is refused"
    );
}

#[tokio::test]
async fn rotation_reports_and_signs_the_effective_expiry_without_renewing_the_key() {
    use crate::governance::signing::TokenVerifier;

    let signer = TokenSigner::from_secret_bytes(&[5u8; 32], DEFAULT_KID);
    let verifier = TokenVerifier::single(DEFAULT_KID, signer.verifying_key());
    for (row_expiry, requested_expiry, effective_expiry) in [
        (Some(NOW + 60), NOW + 3_600, NOW + 60),
        (Some(NOW + 3_600), NOW + 60, NOW + 60),
        (None, NOW + 3_600, NOW + 3_600),
        (Some(NOW - 1), NOW + 3_600, NOW - 1),
    ] {
        let (gov, store) = gov_and_store().await;
        let (mut row, original) = gov
            .mint_signed_async(NewKeySpec::default(), TOKEN_EXP, NOW)
            .await
            .unwrap();
        row.expires_at = row_expiry;
        store.identity().put_key(&row).await.unwrap();
        gov.refresh_async().await.unwrap();

        let rotated = gov
            .rotate_key_outcome_async(&row.id, requested_expiry)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            rotated.exp, effective_expiry,
            "the response expiry is usable"
        );
        let token = rotated.token.expose(&crate::seal::lend());
        let claims = verifier.verify(token, effective_expiry - 1, None).unwrap();
        assert_eq!(claims.exp, effective_expiry, "the signed expiry agrees");
        assert!(verifier.verify(token, effective_expiry, None).is_err());
        assert_eq!(rotated.key.expires_at, row_expiry);
        let stored = store.identity().get_key(&row.id).await.unwrap().unwrap();
        assert_eq!(
            stored.expires_at, row_expiry,
            "rotation never renews the row"
        );
        assert_ne!(stored.generation_hash, row.generation_hash);
        assert_eq!(stored.rotation_count, row.rotation_count + 1);
        assert!(gov
            .verify_token(original.expose(&crate::seal::lend()), NOW, None)
            .is_none());
        assert_eq!(
            gov.verify_token(token, NOW, None).is_some(),
            effective_expiry > NOW
        );
        assert!(gov.verify_token(token, effective_expiry, None).is_none());
    }
}

async fn key_id_of(_gov: &GovState, store: &crate::persistence::facade::CoreStore) -> String {
    let keys = store.identity().list_keys().await.expect("store read");
    assert_eq!(keys.len(), 1, "exactly the one minted key");
    keys[0].id.clone()
}

fn capture<T>(f: impl FnOnce() -> T) -> (T, Buf) {
    let buf = Buf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let out = tracing::subscriber::with_default(subscriber, f);
    (out, buf)
}

#[derive(Clone, Default)]
struct Buf(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Buf {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}
