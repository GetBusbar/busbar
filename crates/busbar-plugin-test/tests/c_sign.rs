// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-SIGN (ABI-MIN3-INTERFACE §14), after INTERFACE-MOVE row 8: host signing left the plane interface (no
//! production signer was ever wired). Core signs nothing for a plane: a mixed answer's FROM_CORE results still
//! arrive in the §8.6 order, before any other call, and none of them is a signing answer (its bit, P_SIGNED, is
//! retired and never set). A plane stating the retired SIGN number is refused by the loader (plugin-loader
//! `adapters/tests/interface_move_plane.rs`).

use busbar_plugin_abi::plane::P_SIGNED;

use crate::k10_rig::{if_order, order, resolve, runtime, Deployment};

#[test]
fn results_arrive_first_in_order_and_none_is_signed() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let host = deployment.intents(std::sync::Arc::new(deployment.connections()));
    let pieces = resolve(&rt, &host);
    assert_eq!(order(&pieces), if_order());
    assert!(
        order(&pieces).iter().all(|flags| flags & P_SIGNED == 0),
        "core never answers a signing intent"
    );
}
