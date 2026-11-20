// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-REPLAY (ABI-MIN3-INTERFACE §14): A byte-identical replay of a REPLAY-answered request is refused R_REPLAYED
//! and never served from the verdict cache.
//!
//! W1-K10's arms: the replay claim (`ReplayGuard`, one atomic put-if-absent in core's namespace) admits the first
//! sighting only, on every replica: a byte-identical replay on a second replica loses. A signed route's
//! delivery is replay-checked the same way, through its bound auth instance's REPLAY answer (core holds no
//! signed-ingress verifier, D6). The verdict-cache half needs an auth image answering REPLAY through the adapter
//! (busbar-plugin-test carries no auth fixture image yet).
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

use std::sync::Arc;

use busbar_kernel::ingress::replay::StoreReplay;
use busbar_kernel::plane_grants::ReplayGuard as _;
use busbar_kernel::plugin_records::StoreRecords;
use busbar_plugin_abi::host_side::caller::Caller;

use crate::k10_rig::{plane, runtime, store};

#[test]
fn a_replay_claim_is_won_once_on_every_replica() {
    let rt = runtime();
    let shared = rt.block_on(store());
    let first = StoreReplay::new(StoreRecords::new(Arc::clone(&shared)));
    let second = StoreReplay::new(StoreRecords::new(Arc::clone(&shared)));
    let who = plane();
    let key = b"sigv4/AKIDEXAMPLE/20261116T000000Z/9f2c";
    assert_eq!(rt.block_on(first.claim(&who, key, 300)), Ok(true));
    assert_eq!(
        rt.block_on(second.claim(&who, key, 300)),
        Ok(false),
        "a byte-identical replay on another replica is refused"
    );
    assert_eq!(rt.block_on(first.claim(&who, key, 300)), Ok(false));
    assert_eq!(
        rt.block_on(second.claim(&who, b"sigv4/AKIDEXAMPLE/20261116T000000Z/9f2d", 300)),
        Ok(true),
        "another request is a first sighting"
    );
    let other = Caller {
        name: "other",
        ..plane()
    };
    assert_eq!(
        rt.block_on(second.claim(&other, key, 300)),
        Ok(true),
        "claims are per instance"
    );
}

#[test]
#[ignore = "owner: #275 (an auth fixture image answering REPLAY through the adapter)"]
fn a_replay_answer_is_never_served_from_the_verdict_cache() {
    todo!("owner: #275 (C-REPLAY verdict-cache arm)")
}
