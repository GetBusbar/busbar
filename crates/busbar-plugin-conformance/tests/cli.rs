// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RUNNER'S CONTRACT, end to end (SDK-CRATE-DESIGN §5): `busbar-plugin-conformance --image --kind --cases --out` over
//! the engine's own reference images, built as cdylibs from busbar-plugin-test's fixtures (`ref_auth_image`,
//! `ref_export_image`; CI builds every example before the tests, and `with-test-libs` names them). Good images with
//! true cases pass with exit 0 and a `pass` verdict; a false expectation, a broken image, the wrong kind and a
//! misspelt cases file each fail with exit 1 and a `fail` verdict; a call without `--out` is a usage error (2).

use std::path::{Path, PathBuf};
use std::process::Command;

const RUNNER: &str = env!("CARGO_BIN_EXE_busbar-plugin-conformance");

#[test]
fn websocket_client_checks_the_loopback_destination_and_admits_the_image() {
    let out = scratch("ws-client");
    let image = out.join("missing.so");
    for (destination, reason) in [
        ("192.0.2.1:9001", "numeric loopback address"),
        ("127.0.0.1:9001", "the image cannot be read"),
    ] {
        let ran = Command::new(RUNNER)
            .arg("ws-client")
            .arg(&image)
            .args([destination, "/getCaseCount"])
            .output()
            .expect("the runner starts");
        let stderr = String::from_utf8_lossy(&ran.stderr);
        assert_eq!(ran.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(reason), "{stderr}");
        assert!(ran.stdout.is_empty());
    }
    std::fs::remove_dir_all(&out).expect("clean");
}

/// The fixture library `name` (a busbar-plugin-test example): `BUSBAR_TEST_<VAR>_CDYLIB` as `with-test-libs` sets
/// it, else the example beside this test binary's profile directory. Missing is a failure, never a skip.
fn fixture(name: &str, variable: &str) -> PathBuf {
    if let Some(path) = std::env::var_os(variable).map(PathBuf::from) {
        return path;
    }
    let file = if cfg!(target_os = "macos") {
        format!("lib{name}.dylib")
    } else {
        format!("lib{name}.so")
    };
    let profile = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.parent()?.to_path_buf()))
        .unwrap_or_default();
    let path = profile.join("examples").join(&file);
    assert!(
        path.is_file(),
        "no {file}: set {variable} or build busbar-plugin-test's examples ({})",
        path.display()
    );
    path
}

fn ref_auth() -> PathBuf {
    fixture("ref_auth_image", "BUSBAR_TEST_REF_AUTH_CDYLIB")
}

fn ref_export() -> PathBuf {
    fixture("ref_export_image", "BUSBAR_TEST_REF_EXPORT_CDYLIB")
}

fn data(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(file)
}

/// A fresh, empty directory for one test's `--out`.
fn scratch(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-plugin-conformance-cli-{}-{test}",
        std::process::id()
    ));
    if dir.exists() {
        std::fs::remove_dir_all(&dir).expect("clear the scratch directory");
    }
    std::fs::create_dir_all(&dir).expect("make the scratch directory");
    dir
}

struct Ran {
    code: Option<i32>,
    verdict: String,
    report: String,
    stderr: String,
}

fn run(image: &Path, kind: &str, cases: &Path, out: &Path) -> Ran {
    run_env(image, kind, cases, out, &[])
}

/// [`run`] with `env` set for the runner (a service leg's `BUSBAR_TEST_*` job values).
fn run_env(image: &Path, kind: &str, cases: &Path, out: &Path, env: &[(&str, &str)]) -> Ran {
    let output = Command::new(RUNNER)
        .envs(env.iter().copied())
        .arg("--image")
        .arg(image)
        .arg("--kind")
        .arg(kind)
        .arg("--cases")
        .arg(cases)
        .arg("--out")
        .arg(out)
        .output()
        .expect("the runner starts");
    Ran {
        code: output.status.code(),
        verdict: std::fs::read_to_string(out.join("verdict.json")).unwrap_or_default(),
        report: std::fs::read_to_string(out.join("report.txt")).unwrap_or_default(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn assert_verdict(ran: &Ran, suite: &str, status: &str) {
    assert!(
        ran.verdict.starts_with(&format!(
            "{{\"schema\":\"busbar.conformance.verdict/1\",\"suite\":\"{suite}\",\"status\":\"{status}\",\"armed\":true,"
        )),
        "verdict.json:\n{}\nreport.txt:\n{}\nstderr:\n{}",
        ran.verdict,
        ran.report,
        ran.stderr
    );
}

#[test]
fn the_reference_auth_image_passes_its_cases() {
    let out = scratch("auth-pass");
    let ran = run(&ref_auth(), "auth", &data("ref-auth.toml"), &out);
    assert_verdict(&ran, "kind-auth", "pass");
    assert_eq!(ran.code, Some(0), "{}\n{}", ran.report, ran.stderr);
    assert!(ran.report.contains("result: PASS"), "{}", ran.report);
    for id in ["admit", "describe", "open.0", "suite.0"] {
        assert!(
            ran.report
                .lines()
                .any(|l| l.starts_with("PASS") && l.contains(&format!(" {id} "))),
            "{id} did not pass:\n{}",
            ran.report
        );
    }
    std::fs::remove_dir_all(&out).expect("clean");
}

#[test]
fn the_reference_export_image_passes_its_cases() {
    let out = scratch("export-pass");
    let ran = run(&ref_export(), "export", &data("ref-export.toml"), &out);
    assert_verdict(&ran, "kind-export", "pass");
    assert_eq!(ran.code, Some(0), "{}\n{}", ran.report, ran.stderr);
    std::fs::remove_dir_all(&out).expect("clean");
}

#[test]
fn an_expectation_that_does_not_hold_fails_the_run() {
    let out = scratch("auth-wrong");
    let ran = run(&ref_auth(), "auth", &data("ref-auth-wrong.toml"), &out);
    assert_verdict(&ran, "kind-auth", "fail");
    assert_eq!(ran.code, Some(1), "{}\n{}", ran.report, ran.stderr);
    assert!(
        ran.report
            .lines()
            .any(|l| l.starts_with("FAIL") && l.contains(" suite.0 ")),
        "the auth suite case must be the failing one:\n{}",
        ran.report
    );
    assert!(
        ran.report
            .lines()
            .any(|l| l.starts_with("PASS") && l.contains(" admit ")),
        "admission itself still passes:\n{}",
        ran.report
    );
    std::fs::remove_dir_all(&out).expect("clean");
}

#[test]
fn a_broken_image_fails_admission_and_runs_nothing_else() {
    let out = scratch("broken");
    let mut bytes = std::fs::read(ref_auth()).expect("the fixture reads");
    // Keep the stamp scan's view but break the library: every byte past the first page is zeroed.
    for b in bytes.iter_mut().skip(4096) {
        *b = 0;
    }
    let broken = out.join("libbroken.so");
    std::fs::write(&broken, &bytes).expect("write the broken image");
    let ran = run(&broken, "auth", &data("ref-auth.toml"), &out.join("out"));
    assert_verdict(&ran, "kind-auth", "fail");
    assert_eq!(ran.code, Some(1), "{}\n{}", ran.report, ran.stderr);
    assert!(
        ran.report
            .lines()
            .any(|l| l.starts_with("FAIL") && l.contains(" admit ")),
        "{}",
        ran.report
    );
    assert!(
        ran.report
            .lines()
            .any(|l| l.starts_with("NOT RUN") && l.contains(" suite.0 ")),
        "{}",
        ran.report
    );
    std::fs::remove_dir_all(&out).expect("clean");
}

#[test]
fn an_image_of_another_kind_fails() {
    let out = scratch("kind");
    let ran = run(&ref_export(), "auth", &data("ref-auth.toml"), &out);
    assert_verdict(&ran, "kind-auth", "fail");
    assert_eq!(ran.code, Some(1), "{}\n{}", ran.report, ran.stderr);
    assert!(ran.report.contains("export plugin"), "{}", ran.report);
    std::fs::remove_dir_all(&out).expect("clean");
}

#[test]
fn a_misspelt_cases_file_fails_naming_the_key() {
    let out = scratch("misspelt");
    let ran = run(&ref_export(), "export", &data("misspelt.toml"), &out);
    assert_verdict(&ran, "kind-export", "fail");
    assert_eq!(ran.code, Some(1), "{}\n{}", ran.report, ran.stderr);
    assert!(ran.verdict.contains("export[0].setings"), "{}", ran.verdict);
    std::fs::remove_dir_all(&out).expect("clean");
}

#[test]
fn a_call_without_out_is_a_usage_error() {
    let output = Command::new(RUNNER)
        .args(["--image", "x", "--kind", "auth", "--cases", "c.toml"])
        .output()
        .expect("the runner starts");
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn the_usage_names_the_wipe_deferral_switch() {
    let output = Command::new(RUNNER)
        .arg("--help")
        .output()
        .expect("the runner starts");
    assert_eq!(output.status.code(), Some(0));
    let usage = String::from_utf8_lossy(&output.stdout);
    assert!(usage.contains("[--wipe-proved-elsewhere]"), "{usage}");
}

/// GAP-021-13: `needs.fetch_live` takes its loopback origin from the job and opens; a named host is refused as a live
/// origin, failing its case with the key named (the runner dials nothing the case did not state as loopback).
#[test]
fn a_live_fetch_origin_is_read_from_the_job_and_held_to_loopback() {
    let out = scratch("live-fetch");
    let ran = run_env(
        &ref_export(),
        "export",
        &data("live-fetch.toml"),
        &out,
        &[("BUSBAR_TEST_LIVE_ORIGIN", "https://127.0.0.1:8200")],
    );
    assert_verdict(&ran, "kind-export", "pass");
    assert_eq!(ran.code, Some(0), "{}\n{}", ran.report, ran.stderr);
    std::fs::remove_dir_all(&out).expect("clean");

    let out = scratch("live-fetch-wrong");
    let ran = run(
        &ref_export(),
        "export",
        &data("live-fetch-wrong.toml"),
        &out,
    );
    assert_verdict(&ran, "kind-export", "fail");
    assert_eq!(ran.code, Some(1), "{}\n{}", ran.report, ran.stderr);
    assert!(
        ran.report
            .lines()
            .any(|l| l.starts_with("FAIL") && l.contains(" open.0 ")),
        "the open case with the named host fails:\n{}",
        ran.report
    );
    assert!(ran.report.contains("needs.fetch_live"), "{}", ran.report);
    std::fs::remove_dir_all(&out).expect("clean");
}
