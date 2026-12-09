// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The node's session store as `build_app_native` builds it: [`SESSION_STORE_CAPACITY`] slots and a
//! default slot life of [`SESSION_STORE_TTL_MS`], each held at its published value.

use std::sync::Arc;

use super::{SESSION_STORE_CAPACITY, SESSION_STORE_TTL_MS};
use crate::session::{SessionKey, SessionStore};

const OWNER: crate::session::OwnerKey = "limit.probe";

/// The store `build_app_native` builds for a first generation (no prior one to carry).
fn production_store() -> SessionStore {
    SessionStore::new(SESSION_STORE_CAPACITY, Some(SESSION_STORE_TTL_MS))
}

#[test]
fn session_store_capacity_admits_n_and_refuses_n_plus_one() {
    assert_eq!(SESSION_STORE_CAPACITY, 65_536);
    let store = production_store();
    for n in 0..65_536u64 {
        store.put(SessionKey(n), OWNER, Arc::new(n), n, false, None);
    }
    assert_eq!(store.len(), 65_536, "65,536 sessions are all held");
    assert!(
        store.get::<u64>(SessionKey(0), OWNER, 65_536).is_some(),
        "the oldest of 65,536 is still held"
    );
    // The first session was just read: the least recently used is now session 1.
    store.put(
        SessionKey(65_536),
        OWNER,
        Arc::new(65_536u64),
        65_537,
        false,
        None,
    );
    assert_eq!(
        store.len(),
        65_536,
        "the 65,537th session is held only by evicting one: the store never passes 65,536"
    );
    assert!(store.get::<u64>(SessionKey(1), OWNER, 65_538).is_none());
    assert!(store
        .get::<u64>(SessionKey(65_536), OWNER, 65_538)
        .is_some());
}

#[test]
fn session_store_ttl_ms_holds_at_its_boundary() {
    assert_eq!(SESSION_STORE_TTL_MS, 60 * 60 * 1_000);
    let store = production_store();
    let at = 1_000_000u64;
    store.put(SessionKey(7), OWNER, Arc::new(7u8), at, false, None);
    assert!(
        store
            .get::<u8>(SessionKey(7), OWNER, at + 3_600_000 - 1)
            .is_some(),
        "one millisecond short of an hour the slot is held"
    );
    assert!(
        store
            .get::<u8>(SessionKey(7), OWNER, at + 3_600_000)
            .is_none(),
        "at exactly an hour the slot has expired"
    );
    assert_eq!(store.len(), 0);
}
