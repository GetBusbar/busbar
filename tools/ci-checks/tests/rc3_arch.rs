// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc3's CI line budget (pm/designs/RC3-DESIGN.md §3.3): `busbar-ci-checks corev3-arch` passes on the real tree and
//! fails a crate over its row and budget rows over the 35,000 ceiling; `corev3-filter` prints the scoreboard's rows.

use std::path::Path;
use std::process::{Command, Output};

fn run(args: &[&str], root: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_busbar-ci-checks"));
    command.args(args);
    if let Some(fixture) = root {
        command.env(
            "BUSBAR_CI_CHECKS_ROOT",
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(fixture),
        );
    }
    command.output().expect("run busbar-ci-checks")
}

fn text(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn the_real_tree_is_within_every_rc3_budget() {
    let output = run(&["corev3-arch"], None);
    let text = text(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("corev3-arch: total "), "{text}");
    assert!(text.contains("corev3-arch: clean"), "{text}");
}

#[test]
fn a_crate_over_its_row_fails_the_build() {
    let output = run(&["corev3-arch"], Some("rc3-over-crate"));
    let text = text(&output);
    assert!(!output.status.success(), "{text}");
    assert!(
        text.contains("`busbar-errors` is 5 lines, over its budget of 3 (+2)"),
        "{text}"
    );
}

#[test]
fn budget_rows_over_the_ceiling_fail_the_build() {
    let output = run(&["corev3-arch"], Some("rc3-over-total"));
    let text = text(&output);
    assert!(!output.status.success(), "{text}");
    assert!(
        text.contains("rows sum to 60501, over the 60500 ceiling"),
        "{text}"
    );
}

#[test]
fn fix1_a_check_without_arguments_refuses_extra_names() {
    for name in ["core-lines", "loc-report"] {
        let output = run(&[name, "no-getrandom"], None);
        let text = text(&output);
        assert!(!output.status.success(), "{name}: {text}");
        assert!(
            text.contains("takes no arguments") && text.contains("no-getrandom"),
            "{name}: {text}"
        );
    }
}

#[test]
fn the_filter_names_every_scoreboard_row() {
    let output = run(&["corev3-filter", "mr/rw-rc3-core"], None);
    let text = text(&output);
    assert!(output.status.success(), "{text}");
    assert!(
        text.contains(
            "(binary_id(busbar-default::root_1) & (test(=cli_validate::version_names_the_crypto_backend_and_its_module)))"
        ),
        "{text}"
    );
}

#[test]
fn a_whole_binary_row_selects_every_test_of_its_binaries() {
    let output = run(
        &["corev3-filter", "mr/rw-rc3-core"],
        Some("rc3-whole-binary"),
    );
    let text = text(&output);
    assert!(output.status.success(), "{text}");
    assert_eq!(
        text.lines().next().unwrap_or_default(),
        "(binary_id(busbar-default::*)) | (binary_id(busbar-default::root_1) & \
         (test(=cli_validate::version_names_the_crypto_backend_and_its_module)))",
        "{text}"
    );
}
