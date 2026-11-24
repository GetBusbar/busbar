// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::merge_group_patch;
use busbar_kernel::config::groups::{ChildDefault, LimitMetric, LimitWindow};
use busbar_kernel::config::{GroupCfg, LimitCfg};

#[test]
fn removed_pre_release_limits_and_drain_keys_are_refused_at_the_settings_door() {
    for (body, key) in [
        (
            serde_json::json!({"limits": {"datagram_line_memory_bytes": 12345}}),
            "datagram_line_memory_bytes",
        ),
        (
            serde_json::json!({"limits": {"datagram_line_memory_bytes": null}}),
            "datagram_line_memory_bytes",
        ),
        (
            serde_json::json!({"limits": {"migration_index_bytes": 1048576}}),
            "migration_index_bytes",
        ),
        (
            serde_json::json!({"limits": {"migration_value_bytes": 1048576}}),
            "migration_value_bytes",
        ),
        (
            serde_json::json!({"advanced": {"shutdown": {"drain_timeout": "30s"}}}),
            "shutdown",
        ),
        (
            serde_json::json!({"advanced": {"governance": {"max_pending_checkpoints": 7}}}),
            "governance",
        ),
    ] {
        let err = serde_json::from_value::<busbar_kernel::config::overlay::RootSettings>(body)
            .expect_err("PUT /config/settings refuses a removed pre-release key");
        let msg = err.to_string();
        assert!(
            msg.contains("unknown field") && msg.contains(key),
            "expected an unknown-field error naming `{key}`; got: {msg}"
        );
    }
}

fn budget(cents: u64) -> LimitCfg {
    LimitCfg {
        selected: None,
        of: None,
        metric: LimitMetric::Budget,
        amount: cents,
        per: Some(LimitWindow::Month),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }
}

#[test]
fn patch_limits_preserves_other_fields() {
    let base = GroupCfg {
        parent: Some("team".into()),
        enabled: true,
        limits: vec![budget(3_000)],
        child_default: None,
    };
    let out = merge_group_patch(base, None, None, Some(vec![budget(5_000)]), None);
    assert_eq!(out.parent.as_deref(), Some("team"));
    assert!(out.enabled);
    assert_eq!(out.limits.len(), 1);
    assert_eq!(out.limits[0].amount, 5_000);
    assert!(out.child_default.is_none());
}

#[test]
fn patch_enabled_only_freezes_without_touching_limits() {
    let base = GroupCfg {
        parent: Some("team".into()),
        enabled: true,
        limits: vec![budget(3_000)],
        child_default: Some(ChildDefault {
            limits: vec![budget(500)],
        }),
    };
    let out = merge_group_patch(base, None, Some(false), None, None);
    assert!(!out.enabled);
    assert_eq!(out.limits[0].amount, 3_000);
    assert_eq!(out.parent.as_deref(), Some("team"));
    let cd = out.child_default.expect("child_default preserved");
    assert_eq!(cd.limits[0].amount, 500);
}

#[test]
fn empty_patch_is_identity() {
    let base = GroupCfg {
        parent: Some("p".into()),
        enabled: false,
        limits: vec![budget(1)],
        child_default: None,
    };
    let out = merge_group_patch(base.clone(), None, None, None, None);
    assert_eq!(out, base);
}

#[test]
fn group_explicit_clear_preserves_legacy_null_and_distinguishes_empty_template() {
    use super::GroupPatchReq;
    let base = GroupCfg {
        parent: Some("parent".into()),
        child_default: Some(ChildDefault {
            limits: vec![budget(7)],
        }),
        ..Default::default()
    };
    for body in [
        r#"{}"#,
        r#"{"parent":null,"child_default":null,"limits":null,"enabled":null}"#,
    ] {
        let patch: GroupPatchReq = serde_json::from_str(body).unwrap();
        assert_eq!(patch.apply(base.clone()).unwrap(), base);
    }
    let patch: GroupPatchReq =
        serde_json::from_str(r#"{"clear":["parent","child_default"]}"#).unwrap();
    let cleared = patch.apply(base.clone()).unwrap();
    assert!(cleared.parent.is_none());
    assert!(cleared.child_default.is_none());
    assert_eq!(cleared.limits, base.limits);
    let patch: GroupPatchReq = serde_json::from_str(r#"{"child_default":{}}"#).unwrap();
    assert_eq!(
        patch.apply(base.clone()).unwrap().child_default,
        Some(ChildDefault::default())
    );
    for body in [
        r#"{"parent":"new","clear":["parent"]}"#,
        r#"{"child_default":{},"clear":["child_default"]}"#,
    ] {
        let patch: GroupPatchReq = serde_json::from_str(body).unwrap();
        assert!(patch.apply(base.clone()).is_err());
    }
    assert!(serde_json::from_str::<GroupPatchReq>(r#"{"clear":["enabled"]}"#).is_err());
}

#[test]
fn hook_explicit_edit_preserves_private_settings_and_replacement_remains_explicit() {
    use super::PatchSettingsReq;
    use serde_json::json;
    let existing = json!({"credential":{"env":"PRIVATE"},"visible":1,"remove_me":true})
        .as_object()
        .unwrap()
        .clone();
    let request: PatchSettingsReq = serde_json::from_value(
        json!({"edit":{"set":{"visible":2,"nullable":null},"remove":["remove_me"]}}),
    )
    .unwrap();
    let edited = request.apply(existing.clone().into()).unwrap();
    let edited = serde_json::to_value(edited.authoring(&busbar_kernel::seal::acquire())).unwrap();
    let edited = edited.as_object().unwrap();
    assert_eq!(edited["credential"], existing["credential"]);
    assert_eq!(edited["visible"], 2);
    assert!(edited["nullable"].is_null());
    assert!(!edited.contains_key("remove_me"));
    let request: PatchSettingsReq =
        serde_json::from_value(json!({"settings":{"visible":3}})).unwrap();
    assert_eq!(
        request.apply(existing.clone().into()).unwrap(),
        json!({"visible":3}).as_object().unwrap().clone().into()
    );
    for body in [
        json!({}),
        json!({"settings":{},"edit":{}}),
        json!({"edit":{"set":{"credential":null},"remove":["credential"]}}),
    ] {
        let request: PatchSettingsReq = serde_json::from_value(body).unwrap();
        assert!(request.apply(existing.clone().into()).is_err());
    }
    for body in [
        json!({"settings":null}),
        json!({"settings":{},"edit":null}),
        json!({"edit":{"unknown":true}}),
    ] {
        assert!(serde_json::from_value::<PatchSettingsReq>(body).is_err());
    }
}

#[test]
fn group_budget_readback_preserves_exact_u64_wire() {
    use crate::v1::contract::GroupView;
    let cfg: GroupCfg = serde_json::from_str(r#"{"limits":[{"budget":9007199254740993,"per":"month"}],"child_default":{"limits":[{"budget":7,"per":"day"}]}}"#).unwrap();
    let view = GroupView::from_cfg("group", &cfg);
    let encoded = serde_json::to_string(&view).unwrap();
    assert!(encoded.contains("9007199254740993"));
}

#[test]
fn hook_admin_writes_require_canonical_module_and_phase() {
    let canonical = serde_json::json!({"kind":"tap","module":"observer","phase":["response"]});
    let register: super::RegisterHookReq = serde_json::from_value(serde_json::json!({
        "name":"observer", "config":canonical,
    }))
    .unwrap();
    assert_eq!(
        register.config.resolved_stages(),
        vec![busbar_kernel::config::HookStage::Response]
    );
    for retired in [
        serde_json::json!({"kind":"tap","module":"observer","at":"response"}),
        serde_json::json!({"kind":"tap","plugin":"observer","phase":["response"]}),
    ] {
        assert!(
            serde_json::from_value::<super::RegisterHookReq>(serde_json::json!({
                "name":"observer", "config":retired,
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<super::PutHookReq>(serde_json::json!({
                "config":retired,
            }))
            .is_err()
        );
    }
}

/// A group holding a budget of a unit, `{ budget: 50, of: <unit>, per: month }`, round-trips
/// through the admin write and read paths: the published Group form accepts it (and refuses `of`
/// beside any other metric, as the parser does), the POST, PUT and PATCH bodies parse it to one
/// group, the stored form reads back the same, the group view names the unit beside the budget,
/// and the view's limit written back in the compact form is the same group. It runs in a child
/// process: the made-up sum it installs joins that process's one list of units, which the
/// generated forms read, and never reaches the document the other tests generate.
#[cfg(feature = "openapi-schema")]
#[test]
fn a_budget_of_a_unit_round_trips_through_the_admin_write_and_read_paths() {
    use serde_json::json;
    const CHILD: &str = "BUSBAR_ADMIN_BUDGET_OF_UNIT_ROUND_TRIP";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::a_budget_of_a_unit_round_trips_through_the_admin_write_and_read_paths"
        );
        let (_, name) = full.split_once("::").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success()
                && stdout
                    .lines()
                    .any(|line| line.starts_with("test result: ok. 1 passed;")),
            "{name} did not pass in the child:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    /// The plane declaring the made-up sum: unique to this test.
    const PLANE: &str = "admin-budget-of-unit";
    const SUM: &str = "admin_widget_points";
    busbar_kernel::governance::units::install_unit_sums(vec![
        busbar_kernel::governance::units::UnitSum {
            name: SUM.into(),
            plane: PLANE.into(),
            fallback: false,
            classes: vec![Box::<str>::from("widgets"), Box::<str>::from("gadgets")].into(),
        },
    ])
    .expect("the fixture sum installs");

    let limit = json!({"budget":50,"of":SUM,"per":"month"});
    let config = json!({"limits":[limit]});

    // The accepted form: the published Group form takes the budget of the unit, and refuses `of`
    // beside a metric that is not a budget, exactly as the parser does.
    let defs = crate::v1::json::config_forms::schema_document()["$defs"].clone();
    let form = crate::v1::json::config_forms::validator(&json!({
        "$schema":"https://json-schema.org/draft/2020-12/schema",
        "x-busbar-settings-profile":"integer-token-v1",
        "$defs":defs,
        "$ref":"#/$defs/Group"
    }));
    assert!(form.is_valid(&config), "the Group form accepts {config}");
    for wrong in [
        json!({"limits":[{"requests":50,"of":SUM,"per":"month"}]}),
        json!({"limits":[{"budget":50,"of":"admin_no_such_unit","per":"month"}]}),
    ] {
        assert!(!form.is_valid(&wrong), "the Group form refuses {wrong}");
        assert!(serde_json::from_value::<GroupCfg>(wrong).is_err());
    }

    // Write: the POST, PUT and PATCH bodies all parse it to one group.
    let posted: super::RegisterGroupReq =
        serde_json::from_value(json!({"name":"team","config":config})).expect("POST body parses");
    let put: super::PutGroupReq =
        serde_json::from_value(json!({"config":config})).expect("PUT body parses");
    assert_eq!(posted.name, "team");
    assert_eq!(posted.config, put.config);
    let patch: super::GroupPatchReq =
        serde_json::from_value(json!({"limits":[limit]})).expect("PATCH body parses");
    assert_eq!(
        patch.apply(GroupCfg::default()).unwrap().limits,
        put.config.limits
    );
    let written = &posted.config.limits[0];
    assert_eq!(
        (written.metric, written.amount, written.of, written.per),
        (LimitMetric::Budget, 50, Some(SUM), Some(LimitWindow::Month))
    );

    // Stored and loaded again: the overlay keeps the group's own serialized form.
    let stored: GroupCfg =
        serde_json::from_str(&serde_json::to_string(&posted.config).unwrap()).unwrap();
    assert_eq!(stored, posted.config);

    // Read: the group view names the unit beside the budget.
    let view =
        serde_json::to_value(crate::v1::contract::GroupView::from_cfg("team", &stored)).unwrap();
    assert_eq!(
        view["limits"],
        json!([{"metric":"budget","amount":50,"of":SUM,"per":"month"}])
    );

    // And back: the view's limit, written in the compact form, is the same group.
    let shown = &view["limits"][0];
    let mut again = serde_json::Map::new();
    again.insert(
        shown["metric"].as_str().unwrap().to_owned(),
        shown["amount"].clone(),
    );
    again.insert("of".to_owned(), shown["of"].clone());
    again.insert("per".to_owned(), shown["per"].clone());
    let rewritten: super::PutGroupReq =
        serde_json::from_value(json!({"config":{"limits":[again]}})).expect("PUT body parses");
    assert_eq!(rewritten.config, stored);
}
