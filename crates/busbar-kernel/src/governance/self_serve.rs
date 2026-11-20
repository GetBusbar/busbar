// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

/// The self-serve key id of `user_sub` at `epoch` under the signing seed `seed`: the id a self mint
/// derives (`self_serve_subject_id`). Core's records step (MIGRATE-ON-BOOT r42 §6 (4)) verifies a
/// 1.5.5 self key against it, so a converted key keeps its id and its usage.
#[must_use]
pub fn self_subject_id(seed: &[u8; 32], user_sub: &str, epoch: u64) -> String {
    crate::off_path::governance::self_serve::self_serve_subject_id(seed, user_sub, epoch)
}

// The self-serve mint and refresh run once per login or refresh, off the request path: they live
// in `crate::off_path::governance::self_serve`.
impl GovState {
    /// Whether the subject itself is held (pre-GA: a completed principal transition), whatever its
    /// keys say. Read by the self mint and by chain verify; the empty set is the fast path.
    pub(crate) fn subject_held(&self, user_sub: &str) -> bool {
        let holds = self
            .transition_self_holds
            .read()
            .unwrap_or_else(|p| p.into_inner());
        !holds.is_empty() && holds.contains(user_sub)
    }
}
