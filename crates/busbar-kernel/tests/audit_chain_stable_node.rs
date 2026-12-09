// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AUDIT-CHAIN-STABLE (MAIN ruling, 9 Dec 2026): a node appends its admin audit to ONE chain named
//! by its stable node identity (`node.id`, or the identity its data directory keeps), so a restart
//! continues that chain instead of opening one per incarnation. A process of its own: it publishes
//! its live node once, as boot does, with the stable identity `edge-1` and the incarnation 7.

use busbar_kernel::persistence;

#[path = "../src/tests/real_store.rs"]
mod real_store;

use std::sync::Arc;

use busbar_kernel::persistence::boot_identity::{live, publish_live, BootIdentity};
use busbar_kernel::persistence::node_identity as nid;

/// The chain this process appends its admin audit to (`auditlog::own_chain`, the chain
/// `GET /audit/stream` reads by default and every admin row is stored under) is the stable node
/// id, never the incarnation (`node_` + 16 hex): a second incarnation of `edge-1` continues the
/// chain this one writes.
#[tokio::test]
async fn the_admin_audit_chain_is_named_by_the_stable_node_id_not_the_incarnation() {
    let store = real_store::core().await;
    let identity = BootIdentity::new(Arc::clone(&store)).expect("a boot identity");
    let stable = nid::operator_id("edge-1").expect("an operator node id");
    publish_live(
        Arc::new(identity),
        nid::NodeIdentity {
            stable,
            source: nid::StableSource::Persisted,
            incarnation: 7,
        },
        "audit-chain-stable".to_string(),
    );
    let published = live().expect("this process's live node is published");
    assert_eq!(
        published.node_id(),
        "node_0000000000000007",
        "the incarnation is this boot's own"
    );
    assert_eq!(
        busbar_kernel::audit::auditlog::own_chain(),
        "edge-1",
        "the admin audit chain is named by the stable node id, so a restart continues it"
    );
}
