// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A budget of a declared unit as the published Group form takes it: the form half of
//! busbar-core-admin's `a_budget_of_a_unit_round_trips_through_the_admin_write_and_read_paths`
//! (src/v1/json/tests/patch_tests.rs; the write, store and read half stays there), moved with the
//! generator.

/// A budget of a declared unit (`{"budget": N, "of": <sum>, "per": <window>}`): the published Group
/// form accepts it and refuses `of` beside any other metric or naming no declared unit, as the
/// parser does. It runs in a child process: the made-up sum it installs joins that process's one
/// list of units, which the generated forms read, and never reaches the document the other tests
/// generate.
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
    let defs = busbar_openapi_gen::schema_document()["$defs"].clone();
    let form = busbar_openapi_gen::validator(&json!({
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
    }
}
