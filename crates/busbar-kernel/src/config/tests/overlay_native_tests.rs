// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::super::overlay::{persist_root_async, OverlayStore, RootSettings};
use super::*;
use busbar_contract::persistence::{
    BackendInfo, Call, ClockObservation, DatasetId, Decision, Failure, Page, PersistenceBackend,
    PreparedCandidate, Read, ReadResult, Scan,
};
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn migration_rows_stream_bounded_current_chunks_before_manifest() {
    let doc = OverlayDoc {
        deleted: vec!["x".repeat(busbar_contract::bounded::MAX_RECORD_BYTES + 17)],
        ..Default::default()
    };
    let bytes = Secret::new(serde_json::to_vec(&doc.authoring(&crate::seal::acquire())).unwrap());
    let seal = crate::seal::lend();
    let mut rows = migration_rows(&bytes, [9; 16]).unwrap();
    let mut assembled = Vec::new();
    let chunks = bytes
        .expose(&seal)
        .len()
        .div_ceil(busbar_contract::bounded::MAX_RECORD_BYTES);
    for index in 0..chunks {
        let (address, chunk) = rows.next().unwrap().unwrap();
        assert_eq!(
            address,
            crate::persistence::scoped::migration_address(
                true,
                "busbar.config.overlay",
                SCHEMA,
                &chunk_key(&[9; 16], index as u64)
            )
            .unwrap()
        );
        assert!(chunk.expose(&seal).len() <= busbar_contract::bounded::MAX_RECORD_BYTES);
        assembled.extend_from_slice(chunk.expose(&seal));
    }
    assert_eq!(&assembled, bytes.expose(&seal));
    let (address, manifest) = rows.next().unwrap().unwrap();
    assert_eq!(
        address,
        crate::persistence::scoped::migration_address(true, "busbar.config.overlay", SCHEMA, HEAD)
            .unwrap()
    );
    let manifest: Head = serde_json::from_slice(manifest.expose(&seal)).unwrap();
    assert_eq!(manifest.length as usize, assembled.len());
    assert_eq!(manifest.digest, Sha256::digest(&assembled));
    assert!(rows.next().is_none());
    assert!(migration_rows(&Secret::new(br#"{"version":999}"#.to_vec()), [9; 16]).is_err());
}

fn settings(fee: i64) -> RootSettings {
    RootSettings {
        // A marker root setting (ROOT-TERM-CUT: `per_request_fee` is no root setting).
        listen: Some(fee.to_string()),
        ..Default::default()
    }
}

#[tokio::test]
async fn native_overlay_rejects_a_stale_carrier_until_explicit_reload() {
    let core = crate::real_store::core().await;
    let first = OverlayStore::from_core(core.clone()).unwrap();
    assert!(first.read_required_async().await.unwrap().is_none());
    let other = OverlayStore::from_core(core).unwrap();
    persist_root_async(Some(&other), &settings(2))
        .await
        .unwrap();
    assert!(persist_root_async(Some(&first), &settings(3))
        .await
        .is_err());
    let (reloaded, doc) = first.reopen_for_reload_async().await.unwrap();
    assert_eq!(doc.unwrap().root.unwrap().listen.as_deref(), Some("2"));
    persist_root_async(Some(&reloaded), &settings(3))
        .await
        .unwrap();
    assert!(persist_root_async(Some(&first), &settings(4))
        .await
        .is_err());
}

struct LostPublication {
    inner: Arc<dyn PersistenceBackend>,
    lose: AtomicBool,
    sent: Mutex<Vec<([u8; 16], [u8; 32])>>,
}
impl PersistenceBackend for LostPublication {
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
            let publication = candidate.candidate().mutations.iter().any(|mutation| matches!(mutation, busbar_contract::persistence::Mutation::Put { address, .. } if address.key.ends_with(HEAD)));
            if publication {
                self.sent
                    .lock()
                    .unwrap()
                    .push((candidate.candidate().id.operation, candidate.fingerprint()));
            }
            let answer = self.inner.commit(candidate, key).await?;
            if publication && self.lose.swap(false, Ordering::SeqCst) {
                Err(Failure::Unknown)
            } else {
                Ok(answer)
            }
        })
    }
}

#[tokio::test]
async fn lost_native_publication_replays_its_exact_candidate_before_new_edits() {
    let backend = Arc::new(LostPublication {
        inner: crate::real_store::native_backend().await,
        lose: AtomicBool::new(false),
        sent: Mutex::new(Vec::new()),
    });
    let core = crate::real_store::core_over(backend.clone()).await;
    let overlay = OverlayStore::from_core(core).unwrap();
    backend.sent.lock().unwrap().clear();
    backend.lose.store(true, Ordering::SeqCst);
    assert!(persist_root_async(Some(&overlay), &settings(7))
        .await
        .is_err());
    assert!(persist_root_async(Some(&overlay), &settings(99))
        .await
        .is_err());
    let sent = backend.sent.lock().unwrap().clone();
    assert!(sent.len() >= 2);
    assert_eq!(sent[0], sent[1]);
    let (reloaded, doc) = overlay.reopen_for_reload_async().await.unwrap();
    assert_eq!(doc.unwrap().root.unwrap().listen.as_deref(), Some("7"));
    persist_root_async(Some(&reloaded), &settings(8))
        .await
        .unwrap();
}

#[test]
fn an_unreadable_or_newer_overlay_refusal_names_config_only_not_the_removed_flag() {
    let unreadable = NativeOverlay::decode(Some(b"{not json".to_vec())).unwrap_err();
    let newer = NativeOverlay::decode(Some(br#"{"version":4294967295}"#.to_vec())).unwrap_err();
    for text in [unreadable, newer] {
        assert!(
            text.contains("--config-only") && !text.contains("--ignore-overlay"),
            "{text}"
        );
    }
}

#[tokio::test]
async fn maintenance_reclaims_an_unpublished_overlay_only_after_its_generation_retires() {
    let core = crate::real_store::core().await;
    let overlay = NativeOverlay::new(core.clone(), Default::default()).unwrap();
    let held = core.record_op().await.unwrap();
    let generation = held.bytes();
    let stages = stage_chunks(&held, b"unpublished");
    assert!(matches!(
        overlay.store.conditional_native(&stages[0]).await,
        Ok(Outcome::Applied)
    ));
    let chunk = chunk_key(&generation, 0);
    let marker = staging_key(&generation);
    core.seed_record_ops(crate::persistence::record_ops::GEN_OPS);
    core.maintain_record_ops().await.unwrap();
    let rotated = core.record_op().await.unwrap();
    assert_ne!(held.gen8(), rotated.gen8());
    core.maintain_record_ops().await.unwrap();
    assert_eq!(
        overlay.get(&chunk).await.unwrap().as_deref(),
        Some(b"unpublished".as_slice())
    );
    assert!(overlay.get(&marker).await.unwrap().is_some());
    drop(stages);
    drop(held);
    core.maintain_record_ops().await.unwrap();
    assert!(overlay.get(&chunk).await.unwrap().is_none());
    assert!(overlay.get(&marker).await.unwrap().is_none());
}

#[test]
fn a_read_of_a_newer_overlay_is_refused_with_busbar_3006_and_an_unreadable_one_is_uncoded() {
    let newer = NativeOverlay::decode(Some(br#"{"version":4294967295}"#.to_vec())).unwrap_err();
    assert!(newer.starts_with("BUSBAR-3006: "), "{newer}");
    let unreadable = NativeOverlay::decode(Some(b"{not json".to_vec())).unwrap_err();
    assert!(
        !unreadable.starts_with("BUSBAR-"),
        "an unreadable overlay's read refusal is uncoded: {unreadable}"
    );
}

#[test]
fn an_apply_over_a_corrupt_overlay_is_refused_with_busbar_3003() {
    let refused = NativeOverlay::decode_for_write(Some(b"{not json".to_vec())).unwrap_err();
    assert!(refused.starts_with("BUSBAR-3003: "), "{refused}");
    assert!(refused.contains("refusing to overwrite"), "{refused}");
}

#[test]
fn an_apply_over_a_newer_overlay_is_refused_with_busbar_3004() {
    let refused =
        NativeOverlay::decode_for_write(Some(br#"{"version":4294967295}"#.to_vec())).unwrap_err();
    assert!(refused.starts_with("BUSBAR-3004: "), "{refused}");
    assert!(refused.contains("refusing to overwrite"), "{refused}");
}
