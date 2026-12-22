// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `verdict`: JUnit reading, partition completeness, the known-failures rules per mode, and the
//! list's shrink-only history, each over a scratch tree (and a scratch git repository).

use std::path::{Path, PathBuf};
use std::process::Command;

use super::verdict::{
    cases, history, ids, judge_in, partition, perf_ids, Mode, Status, FAILING, KNOWN, PERF,
};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("busbar-verdict-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ci-reports/junit")).expect("scratch tree");
    std::fs::create_dir_all(dir.join("ci")).expect("ci dir");
    dir
}

fn jobs(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

/// A nextest-shaped report: (classname, name, status) per case.
fn report(root: &Path, file: &str, rows: &[(&str, &str, Status)]) {
    let mut xml =
        String::from("<?xml version=\"1.0\"?>\n<testsuites name=\"ci\">\n<testsuite name=\"x\">\n");
    for (class, name, status) in rows {
        let body = match status {
            Status::Pass => String::new(),
            Status::Fail => "<failure type=\"test failure\">panicked</failure><system-out>&lt;failure&gt;</system-out>".to_owned(),
            Status::Skip => "<skipped/>".to_owned(),
        };
        xml.push_str(&format!(
            "<testcase name=\"{name}\" classname=\"{class}\" timestamp=\"t\" time=\"0.1\">{body}</testcase>\n"
        ));
    }
    xml.push_str("</testsuite>\n</testsuites>\n");
    std::fs::write(root.join("ci-reports/junit").join(file), xml).expect("report");
}

fn all_partitions(root: &Path) {
    report(root, "test-1-2-run.xml", &[("core", "a", Status::Pass)]);
    report(root, "test-2-2-run.xml", &[("core", "b", Status::Fail)]);
    report(
        root,
        "root-tests-1-1-run.xml",
        &[("dist", "c", Status::Skip)],
    );
}

fn red(root: &Path, mode: Mode) -> Vec<String> {
    judge_in(
        root,
        &[&root.join("ci-reports/junit")],
        &jobs(&["test", "root-tests"]),
        mode,
    )
    .expect("judges")
}

#[test]
fn a_case_fails_on_failure_or_error_and_is_skipped_on_skipped() {
    let xml = "<testsuites><testsuite>\
        <testcase name=\"p\" classname=\"b\"/>\
        <testcase name=\"f\" classname=\"b\"><failure message=\"x\"/></testcase>\
        <testcase name=\"e\" classname=\"b\"><error/></testcase>\
        <testcase name=\"s\" classname=\"b\"><skipped/></testcase>\
        <testcase name=\"k\" classname=\"b\"><flakyFailure/><system-out>&lt;failure&gt;</system-out></testcase>\
        <testcase classname=\"b\" name=\"a&amp;b\"></testcase>\
        </testsuite></testsuites>";
    let got = cases(xml).expect("parses");
    let want = [
        ("b::p", Status::Pass),
        ("b::f", Status::Fail),
        ("b::e", Status::Fail),
        ("b::s", Status::Skip),
        ("b::k", Status::Pass),
        ("b::a&b", Status::Pass),
    ];
    assert_eq!(got.len(), want.len(), "{got:?}");
    for ((id, s), (wid, ws)) in got.iter().zip(want) {
        assert_eq!((id.as_str(), *s), (wid, ws));
    }
    assert!(cases("not xml").is_err());
    assert!(cases("<testsuite><testcase name=\"x\" classname=\"b\">").is_err());
}

#[test]
fn a_report_name_states_its_partition() {
    let j = jobs(&["test", "root-tests"]);
    assert_eq!(
        partition("test-3-5-run", &j),
        Some(("test".to_owned(), 3, 5))
    );
    assert_eq!(
        partition("root-tests-6-6-run", &j),
        Some(("root-tests".to_owned(), 6, 6))
    );
    assert_eq!(partition("test-extra-run", &j), None);
    assert_eq!(partition("test-0-5-run", &j), None);
    assert_eq!(partition("test-6-5-run", &j), None);
    assert_eq!(partition("fmt-1-1", &j), None);
}

#[test]
fn lists_skip_comments_and_perf_ids_join_binary_and_test() {
    assert_eq!(
        ids("# c\n\n b::x \nb::x\na::y\n"),
        vec!["a::y".to_owned(), "b::x".to_owned()]
    );
    let perf = perf_ids("# h\nbusbar-default::bin/busbar\tm::t\tsrc.rs\nbad\n");
    assert_eq!(
        perf.into_iter().collect::<Vec<_>>(),
        vec!["busbar-default::bin/busbar::m::t".to_owned()]
    );
}

#[test]
fn a_missing_partition_or_a_missing_job_is_red() {
    let root = scratch("missing");
    report(&root, "test-1-2-run.xml", &[("core", "a", Status::Pass)]);
    let got = red(&root, Mode::Strict);
    assert!(
        got.iter().any(|r| r.starts_with("test 2/2: no report")),
        "{got:?}"
    );
    assert!(
        got.iter()
            .any(|r| r.starts_with("root-tests: no partition")),
        "{got:?}"
    );
    // an empty report is no report
    report(&root, "test-2-2-run.xml", &[]);
    report(
        &root,
        "root-tests-1-1-run.xml",
        &[("dist", "c", Status::Pass)],
    );
    let got = red(&root, Mode::Strict);
    assert_eq!(got, vec!["test 2/2: no report (never started, no archive, runner lost or cancelled): not run is not pass".to_owned()]);
}

#[test]
fn reports_that_disagree_on_the_count_are_red() {
    let root = scratch("counts");
    report(&root, "test-1-2-run.xml", &[("core", "a", Status::Pass)]);
    report(&root, "test-2-3-run.xml", &[("core", "b", Status::Pass)]);
    report(
        &root,
        "root-tests-1-1-run.xml",
        &[("dist", "c", Status::Pass)],
    );
    let got = red(&root, Mode::Strict);
    assert!(
        got.iter().any(|r| r.contains("different partition counts")),
        "{got:?}"
    );
    assert!(got.iter().any(|r| r.starts_with("test 3/3")), "{got:?}");
}

#[test]
fn ratchet_names_new_fixed_and_not_run_and_writes_the_failing_ids() {
    let root = scratch("ratchet");
    all_partitions(&root);
    // b fails and is not listed (new); a passes and is listed (fixed); c was skipped (not run);
    // d is listed and absent (not run); a job: line is never counted.
    std::fs::write(
        root.join(KNOWN),
        "# list\ncore::a\ndist::c\ncore::d\njob:test 1/2\n",
    )
    .expect("list");
    let got = judge_in(
        &root,
        &[&root.join("ci-reports/junit")],
        &jobs(&["test", "root-tests"]),
        Mode::Ratchet,
    );
    // the scratch tree is no git repository: the history cannot be read, and that is an error
    assert!(got.is_err(), "{got:?}");
    let failing = std::fs::read_to_string(root.join(FAILING)).expect("failing ids written");
    assert_eq!(failing, "core::b\n");
    git_init(&root);
    let got = red(&root, Mode::Ratchet);
    assert_eq!(got.len(), 4, "{got:?}");
    assert!(got[0].starts_with("NEW failure (not in ci/known-failures.txt): core::b"));
    assert!(got[1].starts_with("core::a is listed") && got[1].contains("passes now"));
    assert!(got[2].starts_with("core::d is listed") && got[2].contains("did NOT RUN"));
    assert!(got[3].starts_with("dist::c is listed") && got[3].contains("did NOT RUN"));
}

#[test]
fn ratchet_is_green_when_exactly_the_listed_tests_fail() {
    let root = scratch("green");
    all_partitions(&root);
    report(
        &root,
        "root-tests-1-1-run.xml",
        &[("dist", "c", Status::Pass)],
    );
    std::fs::write(root.join(KNOWN), "core::b\n").expect("list");
    git_init(&root);
    assert_eq!(red(&root, Mode::Ratchet), Vec::<String>::new());
    // strict refuses the same tree: the list is not empty and a test fails
    let got = red(&root, Mode::Strict);
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(got[1] == "strict: core::b fails");
}

#[test]
fn perf_cap_tests_are_not_judged() {
    let root = scratch("perf");
    all_partitions(&root);
    report(
        &root,
        "root-tests-1-1-run.xml",
        &[("dist", "c", Status::Pass)],
    );
    std::fs::write(root.join(PERF), "core\tb\tsrc.rs\n").expect("perf list");
    git_init(&root);
    assert_eq!(red(&root, Mode::Strict), Vec::<String>::new());
}

#[test]
fn the_mode_follows_the_branch_and_the_tag() {
    assert_eq!(Mode::of("dev", ""), Mode::Ratchet);
    assert_eq!(Mode::of("qa", ""), Mode::Ratchet);
    assert_eq!(Mode::of("main", ""), Mode::Strict);
    assert_eq!(Mode::of("", "v1.6.0-rc.1"), Mode::Ratchet);
    assert_eq!(Mode::of("", "v1.6.0"), Mode::Strict);
}

fn git(root: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .status()
        .expect("git runs")
        .success();
    assert!(ok, "git {args:?}");
}

fn git_init(root: &Path) {
    git(root, &["init", "-q"]);
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "--allow-empty", "-m", "base"]);
}

#[test]
fn the_list_may_only_shrink() {
    let root = scratch("history");
    let list = "ci/known-failures.txt";
    std::fs::write(root.join(list), "# h\na::x\nb::y\n").expect("list");
    git_init(&root);
    std::fs::write(root.join(list), "# h, edited\na::x\n").expect("shrink");
    git(&root, &["commit", "-q", "-am", "shrink"]);
    // no base in this history: judged from the list's creation
    assert_eq!(
        history(&root, list, "0000000000000000000000000000000000000000"),
        Ok(Vec::new())
    );
    std::fs::write(root.join(list), "# h, edited\na::x\nc::z\n").expect("grow");
    git(&root, &["commit", "-q", "-am", "grow"]);
    let got =
        history(&root, list, "0000000000000000000000000000000000000000").expect("history reads");
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(
        got[0].ends_with("adds to ci/known-failures.txt (it may only shrink): c::z"),
        "{got:?}"
    );
}

#[test]
fn fix1_a_shallow_clone_cannot_vouch_for_the_list() {
    let root = scratch("shallow");
    let list = "ci/known-failures.txt";
    std::fs::write(root.join(list), "a::x\n").expect("list");
    git_init(&root);
    let head = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["rev-parse", "HEAD"])
        .output()
        .expect("git runs");
    let base = String::from_utf8_lossy(&head.stdout).trim().to_owned();
    std::fs::write(root.join(list), "a::x\nb::y\n").expect("grow");
    git(&root, &["commit", "-q", "-am", "grow"]);
    let url = format!("file://{}", root.display());
    git(&root, &["clone", "-q", "--depth", "1", &url, "shallow"]);
    let got = history(&root.join("shallow"), list, &base);
    assert!(
        got.as_ref().is_err_and(|e| e.contains("shallow")),
        "{got:?}"
    );
}

/// CI clones at depth 1: a list with no id (comments only) claims no exemption, so it needs no history.
#[test]
fn fix1_a_shallow_clone_passes_an_empty_list() {
    let root = scratch("shallow-empty");
    let list = "ci/known-failures.txt";
    std::fs::write(root.join(list), "# h\n").expect("list");
    git_init(&root);
    std::fs::write(root.join(list), "# h, edited\n\n").expect("edit");
    git(&root, &["commit", "-q", "-am", "edit"]);
    let url = format!("file://{}", root.display());
    git(&root, &["clone", "-q", "--depth", "1", &url, "shallow"]);
    let got = history(
        &root.join("shallow"),
        list,
        "0000000000000000000000000000000000000000",
    );
    assert_eq!(got, Ok(Vec::new()));
}

#[test]
fn fix1_a_merge_that_restores_an_id_is_an_addition() {
    let root = scratch("merge");
    let list = "ci/known-failures.txt";
    let head = |root: &Path| {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["rev-parse", "HEAD"])
            .output()
            .expect("git runs");
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    std::fs::write(root.join(list), "a::x\nb::y\n").expect("list");
    git_init(&root);
    let base = head(&root);
    git(&root, &["checkout", "-q", "-b", "side"]);
    std::fs::write(root.join("other.txt"), "x\n").expect("other");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "side"]);
    git(&root, &["checkout", "-q", "-"]);
    std::fs::write(root.join(list), "a::x\n").expect("shrink");
    git(&root, &["commit", "-q", "-am", "shrink"]);
    git(&root, &["merge", "-q", "--no-commit", "--no-ff", "side"]);
    std::fs::write(root.join(list), "a::x\nb::y\n").expect("restore");
    git(&root, &["commit", "-q", "-am", "merge"]);
    let got = history(&root, list, &base).expect("history reads");
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(
        got[0].contains(&head(&root)) && got[0].ends_with("b::y"),
        "{got:?}"
    );
}

#[test]
fn fix1_a_report_cut_off_between_cases_is_not_a_report() {
    let cut = "<testsuites><testsuite><testcase name=\"a\" classname=\"b\"/>";
    assert!(cases(cut).is_err());
    assert!(cases(&format!("{cut}</testsuite>")).is_err());
    let whole = "<testsuite><testcase name=\"a\" classname=\"b\"/></testsuite>\n";
    assert_eq!(cases(whole).expect("a bare suite parses").len(), 1);
}

/// nextest's own store layout, with no copy step in CI: one profile per partition (`ci-<job>-<i>-<n>`,
/// `.config/nextest.toml`), so each partition's report is `<store>/ci-<job>-<i>-<n>/junit.xml`, and the
/// partitions of a pipeline sit side by side under the store directory as GitLab extracts them.
#[test]
fn a_partition_profile_in_the_nextest_store_is_its_report() {
    let root = scratch("store");
    let store = root.join("ci-reports/junit");
    for (profile, rows) in [
        ("ci-test-1-2", vec![("core", "a", Status::Pass)]),
        ("ci-test-2-2", vec![("core", "b", Status::Pass)]),
        ("ci-root-tests-1-1", vec![("dist", "c", Status::Pass)]),
    ] {
        std::fs::create_dir_all(store.join(profile)).expect("profile dir");
        report(&root, &format!("{profile}/junit.xml"), &rows);
    }
    let got = red(&root, Mode::Strict);
    assert!(got.is_empty(), "{got:?}");
}

/// dist/default is its own workspace, so its partition's report is in its own store
/// (`dist/default/target/nextest`): the verdict reads several stores at once, and a partition found in
/// none of them is still missing.
#[test]
fn the_reports_of_several_stores_are_judged_together() {
    let root = scratch("stores");
    let core = root.join("target/nextest");
    let dist = root.join("dist/default/target/nextest");
    for (store, profile, row) in [
        (&core, "ci-test-1-1", ("core", "a")),
        (&dist, "ci-root-tests-1-1", ("dist", "c")),
    ] {
        std::fs::create_dir_all(store.join(profile)).expect("profile dir");
        let xml = format!(
            "<testsuites><testsuite><testcase name=\"{}\" classname=\"{}\"/></testsuite></testsuites>",
            row.1, row.0
        );
        std::fs::write(store.join(profile).join("junit.xml"), xml).expect("report");
    }
    let both = judge_in(
        &root,
        &[core.as_path(), dist.as_path()],
        &jobs(&["test", "root-tests"]),
        Mode::Strict,
    )
    .expect("judges");
    assert!(both.is_empty(), "{both:?}");
    let one = judge_in(
        &root,
        &[core.as_path()],
        &jobs(&["test", "root-tests"]),
        Mode::Strict,
    )
    .expect("judges");
    assert!(
        one.iter()
            .any(|r| r.starts_with("root-tests: no partition")),
        "{one:?}"
    );
}
