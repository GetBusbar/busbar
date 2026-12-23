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
