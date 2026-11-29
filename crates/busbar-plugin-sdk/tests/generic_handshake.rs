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
/// own, store service 1, unchanged on the wire.
#[test]
fn the_recoverable_gate_is_the_store_kinds_service() {
    use busbar_plugin_sdk::host::service_id;
    assert_eq!(
        busbar_plugin_sdk::store::SERVICE_MIGRATE_ADMIT,
        service_id(KindCode::Store, 1),
        "store service 1, unchanged on the wire"
    );
}

static HOST: busbar_plugin_sdk::host::Host = busbar_plugin_sdk::host::Host::new(
    0,
    busbar_plugin_sdk::host::HostFns {
        now: None,
        mono: None,
        random: None,
        crypto: None,
        log: None,
        log_level: None,
        grow: None,
        deployment: None,
        service: None,
    },
);

/// The generic `host::HostExt` names no kind's service. With it in scope, the call `HOST.migrate_admit(1)` resolves
/// to the one trait here that has the method: were the generic trait to have `migrate_admit` again, the call would
/// be ambiguous (E0034) and this test would not compile; the assertion holds that nothing else answered it. The
/// store kind part's `store::HostExt` does have it, and a host without the store service refuses the gate.
#[test]
fn the_generic_host_api_has_no_store_gate_and_the_store_part_has_it() {
    use busbar_plugin_sdk::host::{Host, HostExt as _};

    trait NotGeneric {
        fn migrate_admit(&self, _recoverable: u64) -> &'static str {
            "not in the generic host api"
        }
    }
    impl NotGeneric for Host {}

    assert_eq!(HOST.now_ns(), 0, "the generic HostExt is in scope");
    assert_eq!(HOST.migrate_admit(1), "not in the generic host api");

    let gate: fn(&Host, u64) -> Result<(), busbar_plugin_sdk::fail::Fail> =
        <Host as busbar_plugin_sdk::store::HostExt>::migrate_admit;
    let refused = gate(&HOST, 1).err().map(|fail| fail.code());
    assert_eq!(refused, Some(busbar_plugin_sdk::fail::refused::R_CONFIG));
}
