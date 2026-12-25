// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Authentication clock-expiry regression tests.

use super::*;
use busbar_plugin_sdk::records::{Reply, Writer as _};

#[test]
fn pinned_cached_clock_still_refuses_expired_key() {
    let keys = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
    // Pin the worker monotonic cache before expiry so `cached_wall_ms()` stays frozen behind `exp`.
    busbar_plugin_sdk::host_side::refresh_mono_ns();
    let frozen_s = crate::trust::cached_wall_ms() / 1000;
    let exp = frozen_s.saturating_add(1);
    let (_, token) = keys
        .mint(Mint {
            exp: Some(exp),
            ..Mint::default()
        })
        .expect("mints");
    while now_s() < exp {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let still_frozen_s = crate::trust::cached_wall_ms() / 1000;
    let mut head = Reply::new();
    head.put_pair(
        g::PAIR,
        "authorization",
        format!("Bearer {token}").as_bytes(),
    )
    .expect("fits");
    let chain = Chain(vec![Link::Keys]);
    let outcome = chain.try_authenticate_sync(Records::new(head.as_bytes()), &keys);
    busbar_plugin_sdk::host_side::clear_mono_cache();
    assert!(
        still_frozen_s < exp,
        "cached clock should remain pinned before expiry"
    );
    assert_eq!(
        outcome,
        Some(Outcome::Unverified { presented: true }),
        "expired key must be refused even when cached monotonic clock is pinned"
    );
}

#[test]
fn p0_12_delete_moves_tombstone_out_of_key_table_while_get_still_reads_it() {
    let (store, _held) = crate::journal::fixture::store("p0-12-tombstone");
    let keys = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
    keys.attach_store(Arc::clone(&store)).expect("attach");
    let (k1, _) = keys
        .mint(Mint {
            name: "keep".into(),
            ..Mint::default()
        })
        .expect("mint k1");
    let (k2, _) = keys
        .mint(Mint {
            name: "drop".into(),
            ..Mint::default()
        })
        .expect("mint k2");
    keys.delete_with(&k2.id, None)
        .expect("delete k2")
        .expect("deleted row");
    let got = keys
        .get(&k2.id)
        .expect("GET /keys/{id} must still return the tombstoned metadata row");
    assert!(got.deleted_at.is_some() && !got.enabled);

    let raw = st::host_get_sync(&store, "busbar.keys", "keys.v1", b"table")
        .expect("read table")
        .expect("table bytes");
    let (table_keys, _, _) = decode_state(&raw, &[], false).expect("decode table");
    assert!(
        table_keys.iter().any(|k| k.id == k1.id),
        "live key stays in keys.v1 table"
    );
    assert!(
        table_keys.iter().all(|k| k.id != k2.id),
        "deleted tombstone must be moved out of keys.v1 table into its own row"
    );
}

#[test]
fn p0_3_refresh_syncs_revoked_and_minted_keys_across_peers() {
    let (store, _held) = crate::journal::fixture::store("p0-3-peer-refresh");
    let node_a = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
    let node_b = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
    node_a.attach_store(Arc::clone(&store)).expect("attach a");
    node_b.attach_store(Arc::clone(&store)).expect("attach b");

    let (key, token) = node_a
        .mint(Mint {
            name: "shared".into(),
            ..Mint::default()
        })
        .expect("mint on a");
    assert!(
        node_b.verified(&token).is_none(),
        "peer b does not know key before refresh"
    );
    node_b.refresh().expect("refresh b after mint");
    assert!(
        node_b.verified(&token).is_some(),
        "peer b verifies key after refresh"
    );

    node_a.revoke(&key.id).expect("revoke on a");
    node_b.refresh().expect("refresh b after revoke");
    assert!(
        node_b.verified(&token).is_none(),
        "peer b rejects revoked key after refresh"
    );
}
