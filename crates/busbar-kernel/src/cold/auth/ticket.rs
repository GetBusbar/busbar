// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold code for `auth::native_ticket`: the node's book of unredeemed tickets keys an issuer once,
//! on its first ticket, and sweeps every issuer only when the book is full.

use std::collections::BTreeMap;

use crate::auth::native_ticket::Unredeemed;

impl Unredeemed {
    /// The full book's sweep: let go of every ticket of every issuer that has expired at `now_s`,
    /// and of every issuer left holding none.
    #[cold]
    pub(crate) fn prune_all(&mut self, now_s: u64) {
        let after = now_s.saturating_add(1);
        let mut expired = 0;
        for held in self.by_key.values_mut() {
            let live = held.split_off(&after);
            expired += std::mem::replace(held, live).values().sum::<usize>();
        }
        self.total -= expired;
        self.by_key.retain(|_, held| !held.is_empty());
    }

    /// The soonest expiry of any held ticket (`now_s` when none is held): when a full node refuses a
    /// mint, the caller retries once that ticket has gone.
    #[cold]
    pub(crate) fn earliest_expiry(&self, now_s: u64) -> u64 {
        self.by_key
            .values()
            .filter_map(|held| held.keys().next().copied())
            .min()
            .unwrap_or(now_s)
    }

    /// The first unredeemed ticket of issuer `key`, expiring at `expires_at`: the issuer is keyed
    /// once, here, and held by name until its last ticket is redeemed or expires.
    #[cold]
    pub(crate) fn first_hold(&mut self, key: &str, expires_at: u64) {
        let mut held = BTreeMap::new();
        held.insert(expires_at, 1);
        self.by_key.insert(Box::from(key), held);
        self.total += 1;
    }
}
