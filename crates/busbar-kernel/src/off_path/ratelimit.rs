// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! [`crate::ratelimit`]'s admin mutation charge. The [`MutationLimiter`] meters operator mutations
//! of the admin API (its one caller is the admin verb gate, `busbar-core-admin`), never a data-plane
//! request: an operator action, off the request path.

use crate::ratelimit::{
    Budget, MutationClass, MutationLimiter, RateCheck, MUTATION_RATE_WINDOW_SECS,
};

impl MutationLimiter {
    pub fn check(&self, principal: &str, class: MutationClass, now: u64) -> RateCheck {
        let arrived_in = now - (now % MUTATION_RATE_WINDOW_SECS);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Every entry belongs to the window `latest_window` named when this call began.
        let entries_window = state.latest_window;
        if arrived_in.saturating_add(MUTATION_RATE_WINDOW_SECS) < state.latest_window {
            let since = state.behind_since.map_or(now, |since| since.min(now));
            if now - since >= MUTATION_RATE_WINDOW_SECS {
                // A clock rewind re-bases the limiter to an earlier window; every entry is from the
                // later one, so the window change below drops them all.
                state.latest_window = arrived_in;
                state.behind_since = None;
            } else {
                state.behind_since = Some(since);
            }
        } else {
            state.behind_since = None;
        }

        let window = arrived_in.max(state.latest_window);
        state.latest_window = window;
        if window != entries_window {
            // Every entry is from another window: the budgets restart.
            state.windows.iter_mut().for_each(|budgets| budgets.clear());
        }
        let map = &mut state.windows[class.slot()];

        let limit = class.limit();
        match map.get_mut(principal) {
            Some(entry) => charge(entry, limit),
            // First sight of this principal in this window: key it once.
            None => charge(map.entry(principal.to_owned()).or_insert((0, 0)), limit),
        }
    }
}

/// Charge one mutation against a window budget of `limit`.
fn charge(entry: &mut Budget, limit: u32) -> RateCheck {
    if entry.0 >= limit {
        entry.1 += 1;
        return RateCheck::Denied {
            first_in_window: entry.1 == 1,
        };
    }
    entry.0 += 1;
    RateCheck::Admitted
}
