// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc.2 HANDSHAKE, "a plugin is generic + kind": the generic part holds nothing kind-specific.
//!
//! The records a kind may add to the generic `open` answer (after INSTANCE, CONFIG and CORE_CFG*) are that
//! kind's START_FACTS, declared in the kind part: export its AUDIT_HEAD run and its last CUSTODY, auth its
//! AUTHORIZATION_ENDPOINT, every other kind none. The generic part reads the list per kind and names no kind
//! tag itself.

use busbar_plugin_sdk::generic::start_facts;
use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_sdk::{auth, export};

#[test]
fn the_open_answers_start_facts_are_each_kind_parts_own() {
    assert_eq!(
        start_facts(KindCode::Export),
        &[export::tag::AUDIT_HEAD, export::tag::CUSTODY][..]
    );
    assert_eq!(export::START_FACTS, start_facts(KindCode::Export));
    assert_eq!(
        start_facts(KindCode::Auth),
        &[auth::tag::AUTHORIZATION_ENDPOINT][..]
    );
    assert_eq!(auth::START_FACTS, start_facts(KindCode::Auth));
    for kind in [
        KindCode::Store,
        KindCode::Secret,
        KindCode::Hook,
        KindCode::Plane,
        KindCode::Transport,
    ] {
        assert!(
            start_facts(kind).is_empty(),
            "{}: no kind record in the generic open answer",
            kind.word()
        );
    }
}

/// The store-open recoverable gate (`migrate_admit`) is the store kind's host service: its id is the store part's
/// own, store service 1, unchanged on the wire. (That the generic `host::HostExt` has no `migrate_admit` while
/// `store::HostExt` does is the pair of doc tests on `host::HostExt`.)
#[test]
fn the_recoverable_gate_is_the_store_kinds_service() {
    use busbar_plugin_sdk::host::service_id;
    assert_eq!(
        busbar_plugin_sdk::store::SERVICE_MIGRATE_ADMIT,
        service_id(KindCode::Store, 1),
        "store service 1, unchanged on the wire"
    );
}
