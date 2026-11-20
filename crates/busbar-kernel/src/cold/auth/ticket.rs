// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold code for `auth::native_ticket`: the capacity sweep of the node's book of unredeemed
//! tickets, which runs only when the node already holds as many as it may.

use crate::auth::native_ticket::Unredeemed;

impl Unredeemed {
    /// `auth::native_ticket`: the full book's sweep: let go of every ticket of every key that has
    /// expired at `now_s`, and of every key left holding none.
    #[cold]
    pub(crate) fn prune_expired(&mut self, now_s: u64) {
        let mut expired = 0usize;
        for held in self.by_key.values_mut() {
            let live = held.split_off(&now_s.saturating_add(1));
            expired += std::mem::replace(held, live).values().sum::<usize>();
        }
        self.total -= expired;
        self.by_key.retain(|_, held| !held.is_empty());
    }
}
