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
