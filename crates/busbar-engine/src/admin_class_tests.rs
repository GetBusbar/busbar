// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for declared admin budget classes (`x-busbar-rate-class: config` in `D_ADMIN_OPENAPI`).

use crate::snapshot::{declared_config, Route};

fn admin(id: u32, methods: u32, pattern: &str) -> Route {
    Route {
        id,
        methods,
        flags: busbar_plugin_sdk::plane::ROUTE_ADMIN,
        caller: 0,
        scope: 0,
        issues: false,
        money: false,
        charges: None,
        audience: None,
        auth_instances: Vec::new(),
        media_listen: None,
        span: None,
        pattern: pattern.into(),
        ..Route::default()
    }
}

#[test]
fn a_mutating_operation_declaring_config_is_held_to_the_config_budget() {
    // METHOD bits: GET 1, POST 4, DELETE 32.
    let routes = [
        admin(7, 1 | 4, "/agents/connect"),
        admin(8, 32, "/agents/{name}"),
    ];
    let fragment = r#"{"/agents/connect":{"post":{"x-busbar-rate-class":"config"},"get":{}},"/agents/{name}":{"delete":{}}}"#;
    assert_eq!(declared_config(&routes, Some(fragment)), Ok(vec![(7, 4)]));
    assert_eq!(declared_config(&routes, None), Ok(Vec::new()));
}

#[test]
fn a_declaration_core_cannot_apply_names_its_path() {
    let routes = [admin(7, 1 | 4, "/agents/connect")];
    for fragment in [
        r#"{"/agents/connect":{"get":{"x-busbar-rate-class":"config"}}}"#,
        r#"{"/agents/connect":{"post":{"x-busbar-rate-class":"crud"}}}"#,
        r#"{"/agents/other":{"post":{"x-busbar-rate-class":"config"}}}"#,
    ] {
        let refused = declared_config(&routes, Some(fragment)).expect_err(fragment);
        assert!(
            refused.starts_with("admin path /agents/") && refused.ends_with(
                "declares x-busbar-rate-class where core cannot apply it: only `config`, on a mutating operation \
                 of one of the plane's admin routes"
            ),
            "{refused}"
        );
    }
}

#[test]
fn records_discard_and_audit_headless_skip_sealed_ring() {
    let ledger = crate::audit::Ledger::default();
    ledger.set_records_discard(true);
    ledger.seal(crate::audit::Unit {
        instance: "models".into(),
        status: 200,
        arrived_ms: 1_700_000_000_000,
        request_id: 1,
        ..crate::audit::Unit::default()
    });
    let page = ledger.records_checked("").expect("records page");
    assert!(
        page.contains(r#""items":[]"#),
        "records_discard skips 2,048-record ring retention: {page}"
    );

    ledger.set_audit_headless(true);
    ledger.seal(crate::audit::Unit {
        instance: "models".into(),
        status: 200,
        arrived_ms: 1_700_000_000_001,
        request_id: 2,
        ..crate::audit::Unit::default()
    });
    let page2 = ledger.records_checked("").expect("records page 2");
    assert!(
        page2.contains(r#""items":[]"#),
        "audit_headless skips per-request sealing: {page2}"
    );
}
