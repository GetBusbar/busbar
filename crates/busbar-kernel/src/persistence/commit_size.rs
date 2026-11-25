// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 MW: THE REAL ENCODED SIZE of a commit against a store's declared request bound
//! (`CoreStore::request_bound`, M16). The money writer's chunk estimate is a guess; before a
//! candidate is sent it is encoded exactly as the plugin store adapter encodes a commit
//! (`busbar_ports::codec::store::encode_candidate`) into a buffer of the bound, so a candidate the
//! store would refuse for size is halved before it is ever sent.
//!
//! It lives here because only the persistence facade may mint a commit key (`slot_seal`). The key's
//! wire is a fixed-size `(slot, seq)`, so a placeholder key measures the same bytes. Its caller is
//! the money writer's commit chunking (`governance::batch::commit`).

use busbar_contract::persistence::PreparedCandidate;

/// Whether `prepared` encodes within `bound` bytes as a store commit request.
pub fn encodes_within(prepared: &PreparedCandidate, bound: usize) -> bool {
    let Some(key) = super::slot_seal::slotted(1, 1) else {
        return false;
    };
    let mut out = busbar_plugin_abi::host_side::out_bufs::BufQueues::global().acquire(bound);
    busbar_ports::codec::store::encode_candidate(&mut out, prepared, &key, &crate::seal::lend())
        .is_ok()
}
