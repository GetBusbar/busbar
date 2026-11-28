// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 section 17: engine events become rows of the one feed.

use super::*;

#[test]
fn boot_writes_node_boot() {
    let row = event_row(
        &node_boot(&["open_relay", "ephemeral_store"]),
        Some("node_00000000000000a1"),
        0,
    );
    assert_eq!(row.action, "node.boot");
    assert_eq!(row.principal, "node:node_00000000000000a1");
    assert_eq!(row.severity, "warning");
    assert_eq!(
        row.data.as_str(),
        r#"{"posture":["open_relay","ephemeral_store"]}"#
    );
    let clean = event_row(&node_boot(&[]), Some("node_00000000000000a1"), 0);
    assert_eq!(clean.severity, "info");
    assert_eq!(clean.data.as_str(), r#"{"posture":[]}"#);
}

#[test]
fn event_rows_carry_instance_and_severity() {
    let event = EngineEvent {
        action: "store.disconnected",
        kind: Some("store".into()),
        instance: Some("main".into()),
        severity: "error",
        outcome: Some("degraded"),
        ..Default::default()
    };
    let row = event_row(&event, Some("node_1"), 0);
    assert_eq!(row.kind.as_deref(), Some("store"));
    assert_eq!(row.instance.as_deref(), Some("main"));
    assert_eq!(row.severity, "error");
    assert_eq!(row.outcome, "degraded");
    assert_eq!(row.resource, "store:main");
    assert_eq!(row.principal, "node:node_1");
    assert_eq!(node_principal(None), "node:unpublished");
}

#[test]
fn diagnostic_raised_coalesced() {
    let mut c = Coalescer::default();
    assert_eq!(c.admit("diagnostic.raised", "1002", 100), Some(0));
    assert_eq!(c.admit("diagnostic.raised", "1002", 100), None);
    assert_eq!(c.admit("diagnostic.raised", "1002", 100), None);
    assert_eq!(
        c.admit("diagnostic.raised", "1003", 100),
        Some(0),
        "per instance"
    );
    assert_eq!(
        c.admit("store.disconnected", "1002", 100),
        Some(0),
        "per action on the same instance"
    );
    assert_eq!(
        c.admit("diagnostic.raised", "1002", 101),
        Some(2),
        "folded ones are counted"
    );
    assert_eq!(c.admit("diagnostic.raised", "1002", 102), Some(0));
    let row = event_row(
        &diagnostic_raised(1002, "durable-second-writer-detach", 5),
        Some("n"),
        2,
    );
    assert_eq!(row.action, "diagnostic.raised");
    assert_eq!(row.instance.as_deref(), Some("1002"));
    assert_eq!(
        row.data.as_str(),
        r#"{"coalesced":2,"code":1002,"count":5,"name":"durable-second-writer-detach"}"#
    );
}

#[test]
fn coalesced_is_added_only_when_events_were_folded() {
    assert_eq!(data_with_coalesced("", 0), "{}");
    assert_eq!(data_with_coalesced("{}", 3), r#"{"coalesced":3}"#);
    assert_eq!(
        data_with_coalesced(r#"{"a":1}"#, 3),
        r#"{"a":1,"coalesced":3}"#
    );
}

#[test]
fn engine_event_actions_are_in_the_closed_catalogue() {
    for event in [
        node_boot(&[]),
        node_drain(),
        diagnostic_raised(1, "x", 1),
        audit_backpressure("unit"),
        store_disconnected(),
        store_connected(),
        plugin_health("plane", "llm", "quarantined", "fault"),
        plugin_declined("auth", "sso", 5, "license_key is not valid"),
    ] {
        assert!(
            super::super::auditlog::AUDIT_ACTIONS.contains(&event.action),
            "{}",
            event.action
        );
    }
}

/// PERF-1-AUDIT C.2: an engine row the queue refused stays due in its coalescer; every later
/// event of its key folds into it (`data.coalesced`), and nothing is lost.
#[test]
fn a_refused_engine_row_stays_due_and_counts_what_folds_into_it() {
    let mut c = Coalescer::default();
    assert_eq!(c.admit("node.boot", "", 1), Some(0));
    c.hold(node_boot(&[]), 0);
    assert_eq!(c.admit("node.boot", "", 2), None, "held: the event folds");
    assert_eq!(c.admit("node.boot", "", 3), None);
    assert_eq!(c.held(), 1, "one held row per key");
    let held = c.take_held();
    assert_eq!(held.len(), 1);
    assert_eq!(
        held[0].1, 2,
        "both later events are counted in the held row"
    );
    assert_eq!(c.held(), 0);
}

/// C1: a Store outage is bounded by two rows: `store.disconnected` (error, degraded) when the audit
/// flusher's stall is reported, `store.connected` (info, applied) when it commits again. Neither
/// carries the flusher's error text, which may name the Store's endpoint.
#[test]
fn store_outage_rows() {
    let down = event_row(&store_disconnected(), Some("node_1"), 0);
    assert_eq!(down.action, "store.disconnected");
    assert_eq!(down.kind.as_deref(), Some("store"));
    assert_eq!(down.severity, "error");
    assert_eq!(down.outcome, "degraded");
    assert_eq!(down.resource, "node:node_1");
    assert_eq!(down.principal, "node:node_1");
    assert_eq!(down.data.as_str(), "{}");
    let up = event_row(&store_connected(), Some("node_1"), 0);
    assert_eq!(up.action, "store.connected");
    assert_eq!(up.kind.as_deref(), Some("store"));
    assert_eq!(up.severity, "info");
    assert_eq!(up.outcome, "applied");
    assert_eq!(up.data.as_str(), "{}");
}

/// C1: a quarantined plugin instance is one `plugin.health` row naming its kind, configured name and
/// cause; nothing the plugin said is carried.
#[test]
fn plugin_health_row_names_the_instance_and_cause() {
    let row = event_row(
        &plugin_health("plane", "llm", "quarantined", "hung"),
        Some("node_1"),
        0,
    );
    assert_eq!(row.action, "plugin.health");
    assert_eq!(row.kind.as_deref(), Some("plane"));
    assert_eq!(row.instance.as_deref(), Some("llm"));
    assert_eq!(row.resource, "plane:llm");
    assert_eq!(row.severity, "error");
    assert_eq!(row.outcome, "degraded");
    assert_eq!(row.principal, "node:node_1");
    assert_eq!(
        row.data.as_str(),
        r#"{"cause":"hung","state":"quarantined"}"#
    );
}

/// OWNER (the one generic load step: settings > validate > load or fail): a plugin that declines to load is one
/// `plugin.declined` error row naming the kind and the instance, whose message is `plugin declined to load:` and
/// the plugin's own (already scrubbed and cut) reason, with the code and the reason in the data.
#[test]
fn a_declined_load_is_one_error_row_with_the_plugins_reason() {
    let event = plugin_declined("auth", "sso", 5, "license_key is not \"valid\"");
    assert_eq!(event.action, "plugin.declined");
    assert_eq!(event.kind.as_deref(), Some("auth"));
    assert_eq!(event.instance.as_deref(), Some("sso"));
    assert_eq!(event.severity, "error");
    assert_eq!(
        event.message,
        "plugin declined to load: license_key is not \"valid\""
    );
    assert_eq!(
        event.data,
        r#"{"code":5,"reason":"license_key is not \"valid\""}"#
    );
}
