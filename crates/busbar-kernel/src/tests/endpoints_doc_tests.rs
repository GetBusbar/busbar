// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonValueTrait as _;
use busbar_contract::records::VirtualKey;

#[test]
fn an_explicit_empty_scope_list_sees_no_pool() {
    // Core's member set table is the plane's whose root term is `pools` (kind `pool`).
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    let mut key = VirtualKey {
        id: "vk_empty_scopes".to_string(),
        enabled: true,
        ..Default::default()
    };
    key.allowed_scopes = Some(Vec::new());
    assert!(
        !crate::governance::set_allowed(&key, "any-pool"),
        "an explicit empty list is no scopes at all, never all pools"
    );
    key.allowed_scopes = None;
    assert!(
        !crate::governance::set_allowed(&key, "any-pool"),
        "an omitted list is no scopes either (deny by default)"
    );
    key.allowed_scopes = Some(vec![busbar_contract::records::ScopeRef::of("pool", "*")]);
    assert!(
        crate::governance::set_allowed(&key, "any-pool"),
        "only `[\"*\"]` is every pool"
    );
}

fn lane() -> busbar_kernel::store::LaneSnapshot {
    busbar_kernel::store::LaneSnapshot {
        member: "m".to_string(),
        route: "r".to_string(),
        max_concurrent: 7,
        inflight: 0,
        free_slots: 7,
        available: Some(7),
        at_capacity: false,
        availability: Ok(()),
        breaker_state: busbar_kernel::store::BreakerState::Closed,
        ok: 0,
        err: 0,
        client_fault: 0,
        usable: true,
        dead: false,
        dead_reason: String::new(),
        cooldown_remaining_s: 0,
        streak: 0,
        budget: -1,
        trips: 0,
        last_trip_at: 0,
    }
}

/// CLEAN-1.6: `/stats` reports a lane's concurrency cap as `max_concurrent` only; the 1.5.x
/// `limit` alias is gone (clients read `max_concurrent`).
#[test]
fn stats_lane_has_no_limit_alias() {
    let body = crate::endpoints::lane_body(lane(), 0);
    assert_eq!(body["max_concurrent"], 7, "the cap is max_concurrent");
    assert!(
        body.get("limit").is_none(),
        "the `limit` alias is removed in 1.6.0: {body}"
    );
}

/// PLUGIN-FAULT-POLICY v3 N8: a plugin instance's breaker cell appears in `/stats` where the upstream cells do,
/// with the same facts an upstream lane states (state, since, cooldown until, ok, err, last reason). Plugin
/// instances are the deployment's topology: a caller holding a key sees none of them.
#[test]
fn the_plugin_cell_appears_in_the_stats_view() {
    let reading = crate::breaker_readout::PluginBreakerReading {
        kind: "hook",
        instance: "gate".to_string(),
        state: 2,
        trips: 1,
        since: 1_700_000_000,
        cooldown_until: 1_700_000_015,
        ok: 3,
        err: 4,
        last_reason: "fault",
    };
    let cells = crate::endpoints::plugin_cells(std::slice::from_ref(&reading), true);
    assert_eq!(cells.len(), 1, "one cell per instance: {cells:?}");
    let cell = &cells[0];
    assert_eq!(cell["kind"], "hook");
    assert_eq!(cell["instance"], "gate");
    assert_eq!(cell["state"], "open");
    assert_eq!(cell["since"], 1_700_000_000u64);
    assert_eq!(cell["cooldown_until"], 1_700_000_015u64);
    assert_eq!(cell["ok"], 3);
    assert_eq!(cell["err"], 4);
    assert_eq!(cell["last_reason"], "fault");
    for (state, word) in [(0, "closed"), (1, "probing"), (2, "open"), (3, "stopped")] {
        let reading = crate::breaker_readout::PluginBreakerReading {
            state,
            ..reading.clone()
        };
        assert_eq!(
            crate::endpoints::plugin_cells(&[reading], true)[0]["state"],
            word
        );
    }
    assert!(
        crate::endpoints::plugin_cells(&[reading], false).is_empty(),
        "a caller holding a key sees no plugin instance"
    );
}

#[test]
fn a_configured_plane_that_is_not_open_makes_the_node_not_ready_with_busbar_7112() {
    let decl: &'static crate::plane_driver::registry::PlaneDecl = Box::leak(Box::new(
        crate::plane_driver::dispatch::neutral_sibling_decl(
            "unopened-plane",
            "unopened-section",
            "member",
        ),
    ));
    crate::plane_driver::registry::publish_planes(&[decl]);
    let mut app = (*crate::inbound::native::tests::app()).clone();
    app.plane_slots.insert(
        "unopened-plane",
        std::sync::Arc::new(crate::plane_driver::door::DoorSlot {
            section: crate::plane_driver::door::DoorSection::new(
                None,
                "unopened-section",
                busbar_contract::yaml::Value::Null,
            ),
            facing: Default::default(),
            opened: false,
            refused_ms: 1_234,
        }),
    );
    let probes = crate::endpoints::ProbeState::new(None);
    let reasons = probes.readiness(&app);
    let plane = reasons
        .iter()
        .find(|r| r.diagnostic.code == 7112)
        .unwrap_or_else(|| panic!("a plane that is not open is a reason: {reasons:?}"));
    assert_eq!(
        plane.since_ms, 1_234,
        "the reason states when it stopped serving"
    );
}
