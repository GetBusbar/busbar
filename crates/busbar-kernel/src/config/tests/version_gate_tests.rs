// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use super::tests::seed_bytes;
use super::*;
use crate::config::overlay::{
    persist_root_async, read_state_async, OverlayReadState, RootSettings, OVERLAY_VERSION,
};
#[tokio::test]
async fn newer_store_overlay_is_refused_without_overwrite() {
    let store = crate::real_store::core().await;
    let bytes = busbar_contract::json::to_vec(
        &busbar_contract::json::json!({"version":OVERLAY_VERSION+1,"future_security":{"required":true}}),
    )
    .unwrap();
    seed_bytes(store.clone(), &bytes).await;
    let backend = OverlayStore::from_core(store).unwrap();
    assert!(
        matches!(read_state_async(&backend).await, OverlayReadState::VersionTooNew(v) if v == OVERLAY_VERSION + 1)
    );
    assert!(backend.read_required_async().await.is_err());
    assert!(persist_root_async(Some(&backend), &RootSettings::default())
        .await
        .is_err());
    assert_eq!(backend.read_bytes_async().await.unwrap().unwrap(), bytes);
}

/// BUSBAR-3006: a read (boot, reload) of a Store overlay written by a newer busbar is refused
/// with the coded error, never applied.
#[tokio::test]
async fn err_busbar_3006_a_read_of_a_newer_store_overlay_is_refused_with_the_code() {
    let store = crate::real_store::core().await;
    let bytes =
        busbar_contract::json::to_vec(&busbar_contract::json::json!({"version":OVERLAY_VERSION+1}))
            .unwrap();
    seed_bytes(store.clone(), &bytes).await;
    let backend = OverlayStore::from_core(store).unwrap();
    let refused = backend
        .read_required_async()
        .await
        .expect_err("a newer overlay is never read");
    let banner = crate::diagnostics::CONFIG_OVERLAY_VERSION_TOO_NEW
        .banner()
        .to_string();
    assert!(refused.contains(&format!("{banner}: ")), "{refused}");
    assert!(
        refused.contains(&format!("config overlay version {}", OVERLAY_VERSION + 1)),
        "{refused}"
    );
    assert!(refused.contains("--config-only"), "{refused}");
}

/// BUSBAR-3004: a read-modify-write of a Store overlay written by a newer busbar is refused with
/// the coded error, and the stored bytes are not overwritten.
#[tokio::test]
async fn err_busbar_3004_a_write_over_a_newer_store_overlay_is_refused_with_the_code() {
    let store = crate::real_store::core().await;
    let bytes =
        busbar_contract::json::to_vec(&busbar_contract::json::json!({"version":OVERLAY_VERSION+1}))
            .unwrap();
    seed_bytes(store.clone(), &bytes).await;
    let backend = OverlayStore::from_core(store).unwrap();
    let refused = persist_root_async(Some(&backend), &RootSettings::default())
        .await
        .expect_err("a newer overlay is never overwritten");
    let banner = crate::diagnostics::CONFIG_OVERLAY_VERSION_TOO_NEW_RMW
        .banner()
        .to_string();
    assert!(refused.contains(&banner), "{refused}");
    assert!(
        refused.contains("refusing to overwrite it, so this change was not persisted"),
        "{refused}"
    );
    assert_eq!(backend.read_bytes_async().await.unwrap().unwrap(), bytes);
}

/// BUSBAR-3003: a read-modify-write of an unreadable Store overlay is refused with the coded
/// error, and the stored bytes are not overwritten.
#[tokio::test]
async fn err_busbar_3003_a_write_over_an_unreadable_store_overlay_is_refused_with_the_code() {
    let store = crate::real_store::core().await;
    let bytes = b"[\"not an overlay document\"]".to_vec();
    seed_bytes(store.clone(), &bytes).await;
    let backend = OverlayStore::from_core(store).unwrap();
    assert!(matches!(
        read_state_async(&backend).await,
        OverlayReadState::Unreadable
    ));
    let refused = persist_root_async(Some(&backend), &RootSettings::default())
        .await
        .expect_err("an unreadable overlay is never overwritten");
    let banner = crate::diagnostics::CONFIG_OVERLAY_CORRUPT_REFUSE_WRITE
        .banner()
        .to_string();
    assert!(refused.contains(&banner), "{refused}");
    assert!(
        refused.contains("refusing to overwrite it, so this change was not persisted"),
        "{refused}"
    );
    assert_eq!(backend.read_bytes_async().await.unwrap().unwrap(), bytes);
}
