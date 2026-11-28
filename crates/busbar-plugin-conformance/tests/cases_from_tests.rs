// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TEST-KIT TESTS AS DATA, end to end: what a plugin's former busbar-plugin-test tests become in its cases file,
//! run by `busbar-plugin-conformance` over the engine's reference images (busbar-plugin-test's example cdylibs).
//!
//! - the R131 source scan (`[source]`): a clean tree passes, a tree with an `unsafe` token in test code fails;
//! - exact request bytes and port facts (`[[deliver]]`, `observe.fetches`, `port.streams`, `observe.endpoints`):
//!   the reference sink's POSTs pass byte for byte, one wrong byte fails;
//! - a hosted login (`[[login]]`): BEGIN's redirect and the sealed STATE carried into COMPLETE pass, a wrong
//!   subject fails; a login-only image (login, no verify) meets the auth suite with a `[[login]]` case that completes
//!   a login, an image that declares verify still needs its `[[auth]]` case, and `suite_exempt` is refused;
//! - the wipe proof (`observe.wipe`, `{canary}`): on Linux the canary custody handed over is gone after the case;
//!   elsewhere the case fails as not provable, never passes, unless `--wipe-proved-elsewhere` defers the proof to
//!   the Linux leg (refused on Linux), and then every other assertion of the case still runs.
//! - a call cancelled at a parked FETCH (`needs.park`, `expect = "cancelled"`): it passes when the call reaches
//!   the park, and fails when it never does.

use std::path::{Path, PathBuf};
use std::process::Command;

const RUNNER: &str = env!("CARGO_BIN_EXE_busbar-plugin-conformance");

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

fn ref_export() -> PathBuf {
    fixture("ref_export_image", "BUSBAR_TEST_REF_EXPORT_CDYLIB")
}

fn ref_auth() -> PathBuf {
    fixture("ref_auth_image", "BUSBAR_TEST_REF_AUTH_CDYLIB")
}

fn ref_login() -> PathBuf {
    fixture(
        "ref_login_redirect_image",
        "BUSBAR_TEST_REF_LOGIN_REDIRECT_CDYLIB",
    )
}

fn data(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(file)
}

fn scratch(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-plugin-conformance-data-{}-{test}",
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
    run_with(image, kind, cases, out, &[])
}

fn run_with(image: &Path, kind: &str, cases: &Path, out: &Path, extra: &[&str]) -> Ran {
    let output = Command::new(RUNNER)
        .arg("--image")
        .arg(image)
        .arg("--kind")
        .arg(kind)
        .arg("--cases")
        .arg(cases)
        .arg("--out")
        .arg(out)
        .args(extra)
        .output()
        .expect("the runner starts");
    Ran {
        code: output.status.code(),
        verdict: std::fs::read_to_string(out.join("verdict.json")).unwrap_or_default(),
        report: std::fs::read_to_string(out.join("report.txt")).unwrap_or_default(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn line(ran: &Ran, status: &str, id: &str) -> bool {
    ran.report
        .lines()
        .any(|l| l.starts_with(status) && l.contains(&format!(" {id} ")))
}

fn assert_passed(ran: &Ran, ids: &[&str]) {
    assert_eq!(ran.code, Some(0), "{}\n{}", ran.verdict, ran.report);
    assert!(
        ran.verdict.contains(r#""status":"pass""#),
        "{}",
        ran.verdict
    );
    for id in ids {
        assert!(line(ran, "PASS", id), "{id} did not pass:\n{}", ran.report);
    }
}

fn assert_failed(ran: &Ran, id: &str) {
    assert_eq!(ran.code, Some(1), "{}\n{}", ran.verdict, ran.report);
    assert!(
        ran.verdict.contains(r#""status":"fail""#),
        "{}",
        ran.verdict
    );
    assert!(line(ran, "FAIL", id), "{id} did not fail:\n{}", ran.report);
}

#[test]
fn exact_request_bytes_and_port_facts_pass_and_one_wrong_byte_fails() {
    let out = scratch("deliver");
    let ran = run(
        &ref_export(),
        "export",
        &data("ref-export-deliver.toml"),
        &out,
    );
    assert_passed(&ran, &["suite.0", "open.0", "deliver.0", "deliver.1"]);
    let wrong = run(
        &ref_export(),
        "export",
        &data("ref-export-deliver-wrong.toml"),
        &out.join("wrong"),
    );
    assert_failed(&wrong, "deliver.0");
    assert!(
        wrong.report.contains("fetches[1]: body"),
        "{}",
        wrong.report
    );
    std::fs::remove_dir_all(&out).expect("clean");
}

#[test]
fn a_hosted_login_passes_and_a_wrong_subject_fails() {
    let out = scratch("login");
    let ran = run(&ref_login(), "auth", &data("ref-login.toml"), &out);
    assert_passed(&ran, &["login-only", "login.0", "login.1"]);
    assert!(
        ran.report.contains("declares login and no verify"),
        "{}",
        ran.report
    );
    assert!(ran.verdict.contains("login-only"), "{}", ran.verdict);
    let wrong = run(
        &ref_login(),
        "auth",
        &data("ref-login-wrong.toml"),
        &out.join("wrong"),
    );
    assert_failed(&wrong, "login.0");
    std::fs::remove_dir_all(&out).expect("clean");
}

/// `suite_exempt` is not part of the format: a file that states it is refused at parse.
#[test]
fn suite_exempt_is_refused_at_parse() {
    let out = scratch("exempt");
    let cases = out.join("cases.toml");
    let text = std::fs::read_to_string(data("ref-login.toml")).expect("ref-login.toml");
    std::fs::write(
        &cases,
        text.replacen(
            "kind = \"auth\"\n",
            "kind = \"auth\"\nsuite_exempt = \"a login-only image\"\n",
            1,
        ),
    )
    .expect("cases");
    let ran = run(&ref_login(), "auth", &cases, &out.join("out"));
    assert_eq!(ran.code, Some(1), "{}\n{}", ran.verdict, ran.report);
    assert!(
        ran.verdict.contains(r#""status":"fail""#),
        "{}",
        ran.verdict
    );
    assert!(
        ran.verdict.contains("suite_exempt") && ran.verdict.contains("the auth suite is required"),
        "{}",
        ran.verdict
    );
    std::fs::remove_dir_all(&out).expect("clean");
}

/// A login-only image's `[[login]]` cases stand for the auth suite only when one of them completes a login (an
/// identity or a grant): BEGIN-only cases leave the suite unmet.
#[test]
fn a_login_only_file_with_no_completed_login_fails() {
    let out = scratch("login-incomplete");
    let cases = out.join("cases.toml");
    std::fs::write(
        &cases,
        "format = \"busbar.conformance.cases/1\"\nkind = \"auth\"\n\n[image]\nformer_names = [\"ref-login-redirect\"]\n\n[[login]]\nname = \"a begin only\"\nsettings = { subject = \"ada\", capture_to = \"{dir}\" }\n\n[[login.steps]]\nbegin = { redirect_uri = \"https://app.test/callback\", state_key = \"k1\" }\nexpect = { redirect = { present = [\"state\"] } }\n",
    )
    .expect("cases");
    let ran = run(&ref_login(), "auth", &cases, &out.join("out"));
    assert_eq!(ran.code, Some(1), "{}\n{}", ran.verdict, ran.report);
    assert!(
        ran.verdict.contains(r#""status":"fail""#),
        "{}",
        ran.verdict
    );
    assert!(
        ran.verdict.contains("no [[login]] case completes a login"),
        "{}",
        ran.verdict
    );
    std::fs::remove_dir_all(&out).expect("clean");
}

/// NEGATIVE CONTROL for the login-only rule: the reference verifier declares verify, so `[[login]]` cases never
/// stand for its auth suite; the `login-only` check fails naming verify.
#[test]
fn an_image_that_declares_verify_needs_its_auth_suite() {
    let out = scratch("login-verify");
    let cases = out.join("cases.toml");
    std::fs::write(
        &cases,
        "format = \"busbar.conformance.cases/1\"\nkind = \"auth\"\n\n[image]\nformer_names = [\"ref-auth\"]\n\n[[login]]\nname = \"a credential login\"\nsettings = { key = \"Jefe\", subject = \"reference-caller\" }\n\n[[login.steps]]\ncredential = { username = \"reference-caller\", password = \"pw\" }\nexpect = { subject = \"reference-caller\" }\n",
    )
    .expect("cases");
    let ran = run(&ref_auth(), "auth", &cases, &out.join("out"));
    assert_failed(&ran, "login-only");
    assert!(ran.report.contains("declares verify"), "{}", ran.report);
    std::fs::remove_dir_all(&out).expect("clean");
}

/// A plugin source tree for the scan, written at run time (a `.rs` file under this crate's `tests/` must be a
/// compiled target, and the planted token must not sit in this repository's own sources).
fn tree(root: &Path, test_body: &str) -> PathBuf {
    std::fs::create_dir_all(root.join("src")).expect("src");
    std::fs::create_dir_all(root.join("tests")).expect("tests");
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"scan-subject\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
    )
    .expect("manifest");
    std::fs::write(root.join("src/lib.rs"), "pub fn f() {}\n").expect("lib");
    std::fs::write(root.join("tests/case.rs"), test_body).expect("test");
    let cases = root.join("cases.toml");
    std::fs::write(
        &cases,
        "format = \"busbar.conformance.cases/1\"\nkind = \"export\"\n\n[source]\ndir = \".\"\n\n[image]\nformer_names = [\"ref-export\"]\n\n[[export]]\nname = \"the reference sink\"\n",
    )
    .expect("cases");
    cases
}

#[test]
fn the_source_scan_passes_a_clean_tree_and_fails_unsafe_test_code() {
    let out = scratch("scan");
    let clean = tree(&out.join("clean"), "#[test]\nfn t() {}\n");
    let ran = run(&ref_export(), "export", &clean, &out.join("clean-out"));
    assert_passed(&ran, &["scan", "suite.0"]);
    let keyword = format!("{}{}", "uns", "afe");
    let dirty = tree(
        &out.join("dirty"),
        &format!("#[test]\nfn t() {{ let _ = {keyword} {{ 1 }}; }}\n"),
    );
    let ran = run(&ref_export(), "export", &dirty, &out.join("dirty-out"));
    assert_failed(&ran, "scan");
    assert!(ran.report.contains("R131"), "{}", ran.report);
    std::fs::remove_dir_all(&out).expect("clean");
}

#[test]
fn the_wipe_proof_holds_on_linux_and_is_never_passed_elsewhere() {
    let out = scratch("wipe");
    let cases = out.join("cases.toml");
    std::fs::write(
        &cases,
        "format = \"busbar.conformance.cases/1\"\nkind = \"export\"\n\n[image]\nformer_names = [\"ref-export\"]\n\n[[export]]\nname = \"the reference sink\"\n\n[[open]]\nname = \"custody hands a canary; nothing keeps it\"\nexpect = \"ok\"\nneeds.secrets = [{ pointer = \"/auth_header/value\", value = \"{canary}\" }]\nobserve = { wipe = true }\n",
    )
    .expect("cases");
    let ran = run(&ref_export(), "export", &cases, &out.join("out"));
    if cfg!(target_os = "linux") {
        assert_passed(&ran, &["open.0"]);
        assert!(
            ran.report.contains("no copy of the canary"),
            "{}",
            ran.report
        );
    } else {
        assert_failed(&ran, "open.0");
        assert!(ran.report.contains("Linux runner"), "{}", ran.report);
    }
    assert!(
        ran.verdict.contains(r#""wipe_proved_elsewhere":false"#),
        "{}",
        ran.verdict
    );
    assert!(ran.verdict.contains(r#""deferred":[]"#), "{}", ran.verdict);
    std::fs::remove_dir_all(&out).expect("clean");
}

/// `--wipe-proved-elsewhere`: off Linux the wipe observation is deferred to the Linux leg (reported in the report
/// and the verdict, not failing the run); on Linux the flag is refused with the usage, so that leg proves every one.
#[test]
fn wipe_proved_elsewhere_defers_off_linux_and_is_refused_on_linux() {
    let out = scratch("wipe-elsewhere");
    let cases = out.join("cases.toml");
    std::fs::write(
        &cases,
        "format = \"busbar.conformance.cases/1\"\nkind = \"export\"\n\n[image]\nformer_names = [\"ref-export\"]\n\n[[export]]\nname = \"the reference sink\"\n\n[[open]]\nname = \"custody hands a canary; nothing keeps it\"\nexpect = \"ok\"\nneeds.secrets = [{ pointer = \"/auth_header/value\", value = \"{canary}\" }]\nobserve = { wipe = true }\n",
    )
    .expect("cases");
    let ran = run_with(
        &ref_export(),
        "export",
        &cases,
        &out.join("out"),
        &["--wipe-proved-elsewhere"],
    );
    if cfg!(target_os = "linux") {
        assert_eq!(ran.code, Some(1), "{}", ran.stderr);
        assert!(ran.stderr.contains("usage:"), "{}", ran.stderr);
        assert!(
            ran.stderr.contains("--wipe-proved-elsewhere"),
            "{}",
            ran.stderr
        );
        assert!(ran.verdict.is_empty(), "{}", ran.verdict);
    } else {
        assert_passed(&ran, &["suite.0", "open.0"]);
        assert!(
            ran.report.contains("deferred: proved on the Linux leg"),
            "{}",
            ran.report
        );
        assert!(
            ran.verdict.contains(r#""wipe_proved_elsewhere":true"#),
            "{}",
            ran.verdict
        );
        assert!(
            ran.verdict.contains(
                r#""deferred":[{"case":"open.0","observation":"wipe","reason":"deferred: proved on the Linux leg"}]"#
            ),
            "{}",
            ran.verdict
        );
    }
    std::fs::remove_dir_all(&out).expect("clean");
}

/// A deferred wipe defers the wipe observation only: the case's other assertions still run and still fail it.
#[test]
fn a_deferred_wipe_still_runs_every_other_assertion() {
    let out = scratch("wipe-elsewhere-wrong");
    let cases = out.join("cases.toml");
    std::fs::write(
        &cases,
        "format = \"busbar.conformance.cases/1\"\nkind = \"export\"\n\n[image]\nformer_names = [\"ref-export\"]\n\n[[export]]\nname = \"the reference sink\"\n\n[[open]]\nname = \"opens, but the file expects a refusal\"\nexpect = \"config\"\ncode = \"R_CONFIG\"\nneeds.secrets = [{ pointer = \"/auth_header/value\", value = \"{canary}\" }]\nobserve = { wipe = true }\n",
    )
    .expect("cases");
    let flag: &[&str] = if cfg!(target_os = "linux") {
        &[]
    } else {
        &["--wipe-proved-elsewhere"]
    };
    let ran = run_with(&ref_export(), "export", &cases, &out.join("out"), flag);
    assert_failed(&ran, "open.0");
    assert!(!ran.report.contains("Linux runner"), "{}", ran.report);
    std::fs::remove_dir_all(&out).expect("clean");
}

#[test]
fn a_call_cancelled_at_a_parked_fetch_passes_and_one_that_never_parks_fails() {
    let out = scratch("park");
    let write = |name: &str, park_url: &str| {
        let cases = out.join(name);
        std::fs::write(
            &cases,
            format!(
                "format = \"busbar.conformance.cases/1\"\nkind = \"export\"\n\n[image]\nformer_names = [\"ref-export\"]\n\n[[export]]\nname = \"the reference sink\"\n\n[[deliver]]\nname = \"cancelled mid-POST\"\nsettings = {{ url = \"https://127.0.0.1:9/ingest\" }}\nneeds.park = {{ method = \"POST\", url = \"{park_url}\" }}\n\n[[deliver.steps]]\nstream = 1\nlines = ['{{\"a\":1}}']\nexpect = \"cancelled\"\n"
            ),
        )
        .expect("cases");
        cases
    };
    let parked = write("parked.toml", "https://127.0.0.1:9/ingest");
    let ran = run(&ref_export(), "export", &parked, &out.join("parked-out"));
    assert_passed(&ran, &["deliver.0"]);
    let elsewhere = write("elsewhere.toml", "https://127.0.0.1:9/other");
    let ran = run(
        &ref_export(),
        "export",
        &elsewhere,
        &out.join("elsewhere-out"),
    );
    assert_failed(&ran, "deliver.0");
    std::fs::remove_dir_all(&out).expect("clean");
}

/// `{canary}` in a scripted FETCH answer body: the runner holds it only in wiped buffers, so on Linux a sink that
/// never keeps the body passes the wipe proof; elsewhere the case fails as not provable.
#[test]
fn a_canary_in_a_fetch_answer_body_is_planted_and_proven() {
    let out = scratch("canary-body");
    let cases = out.join("cases.toml");
    std::fs::write(
        &cases,
        "format = \"busbar.conformance.cases/1\"\nkind = \"export\"\n\n[image]\nformer_names = [\"ref-export\"]\n\n[[export]]\nname = \"the reference sink\"\n\n[[deliver]]\nname = \"a token-shaped answer body\"\nsettings = { url = \"https://127.0.0.1:9/ingest\" }\nneeds.fetch = [{ method = \"POST\", url = \"https://127.0.0.1:9/ingest\", status = 200, body = \"{canary}\" }]\nobserve = { wipe = true }\n\n[[deliver.steps]]\nstream = 1\nlines = ['{\"a\":1}']\nexpect = { acked = 1 }\n",
    )
    .expect("cases");
    let ran = run(&ref_export(), "export", &cases, &out.join("out"));
    if cfg!(target_os = "linux") {
        assert_passed(&ran, &["deliver.0"]);
    } else {
        assert_failed(&ran, "deliver.0");
        assert!(ran.report.contains("Linux runner"), "{}", ran.report);
    }
    std::fs::remove_dir_all(&out).expect("clean");
}

/// NEGATIVE CONTROL for `{canary}` in a settings bag: the reference sink parses its settings into a plain map and
/// drops it unwiped, so the wipe proof must find the canary (on Linux); elsewhere the case fails as not provable.
#[test]
fn a_canary_in_a_settings_bag_that_the_plugin_keeps_unwiped_is_found() {
    let out = scratch("canary-settings");
    let cases = out.join("cases.toml");
    std::fs::write(
        &cases,
        "format = \"busbar.conformance.cases/1\"\nkind = \"export\"\n\n[image]\nformer_names = [\"ref-export\"]\n\n[[export]]\nname = \"the reference sink\"\n\n[[open]]\nname = \"a literal in the bag\"\nsettings = { note = \"{canary}\" }\nexpect = \"ok\"\nobserve = { wipe = true }\n",
    )
    .expect("cases");
    let ran = run(&ref_export(), "export", &cases, &out.join("out"));
    assert_failed(&ran, "open.0");
    if cfg!(target_os = "linux") {
        assert!(
            ran.report
                .contains("copies of the canary are still in process memory"),
            "{}",
            ran.report
        );
    } else {
        assert!(ran.report.contains("Linux runner"), "{}", ran.report);
    }
    std::fs::remove_dir_all(&out).expect("clean");
}

/// Outage facts: the reference sink answers a 503 with FAILED F_UPSTREAM, the status and the receiver's
/// Retry-After as facts; stating them passes, a wrong Retry-After fails.
#[test]
fn an_outage_answer_states_its_retry_after_and_backend_status() {
    let out = scratch("facts");
    let write = |name: &str, retry: u64| {
        let cases = out.join(name);
        std::fs::write(
            &cases,
            format!("format = \"busbar.conformance.cases/1\"\nkind = \"export\"\n\n[image]\nformer_names = [\"ref-export\"]\n\n[[export]]\nname = \"the reference sink\"\n\n[[deliver]]\nname = \"503 with Retry-After\"\nsettings = {{ url = \"https://127.0.0.1:9/ingest\" }}\nneeds.fetch = [{{ method = \"POST\", url = \"https://127.0.0.1:9/ingest\", status = 503, headers = [[\"retry-after\", \"7\"]] }}]\n\n[[deliver.steps]]\nstream = 1\nlines = ['{{\"a\":1}}']\nexpect = {{ failed = \"F_UPSTREAM\", backend_status = 503, retry_after_s = {retry} }}\n"),
        )
        .expect("cases");
        cases
    };
    let ran = run(
        &ref_export(),
        "export",
        &write("right.toml", 7),
        &out.join("right"),
    );
    assert_passed(&ran, &["deliver.0"]);
    let ran = run(
        &ref_export(),
        "export",
        &write("wrong.toml", 8),
        &out.join("wrong"),
    );
    assert_failed(&ran, "deliver.0");
    std::fs::remove_dir_all(&out).expect("clean");
}

/// A `[[login]]` case that completes a login against the reference redirect image: what a login-only file needs
/// for its auth suite.
const COMPLETES: &str = "\n[[login]]\nname = \"redirect, then complete\"\nsettings = { subject = \"ada\", capture_to = \"{dir}\" }\n\n[[login.steps]]\nbegin = { redirect_uri = \"https://app.test/callback\", state_key = \"k9\", nonce = \"n9\" }\nexpect = { redirect = { present = [\"state\"] } }\n\n[[login.steps]]\ncomplete = { callback_query = \"state=k9&code=ok.n9\", redirect_uri = \"https://app.test/callback\", nonce = \"n9\" }\nexpect = { subject = \"ada\" }\n";

/// `fresh`: each BEGIN must draw its own value of a query parameter. Two BEGINs with their own state keys pass;
/// two with the same one fail.
#[test]
fn each_begin_draws_a_fresh_state() {
    let out = scratch("fresh");
    let write = |name: &str, second: &str| {
        let cases = out.join(name);
        std::fs::write(
            &cases,
            format!("format = \"busbar.conformance.cases/1\"\nkind = \"auth\"\n\n[image]\nformer_names = [\"ref-login-redirect\"]\n\n[[login]]\nname = \"two begins\"\nsettings = {{ subject = \"ada\", capture_to = \"{{dir}}\" }}\n\n[[login.steps]]\nbegin = {{ redirect_uri = \"https://app.test/callback\", state_key = \"k1\" }}\nexpect = {{ redirect = {{ fresh = [\"state\"] }} }}\n\n[[login.steps]]\nbegin = {{ redirect_uri = \"https://app.test/callback\", state_key = \"{second}\" }}\nexpect = {{ redirect = {{ fresh = [\"state\"] }} }}\n{COMPLETES}"),
        )
        .expect("cases");
        cases
    };
    let ran = run(
        &ref_login(),
        "auth",
        &write("fresh.toml", "k2"),
        &out.join("fresh"),
    );
    assert_passed(&ran, &["login.0"]);
    let ran = run(
        &ref_login(),
        "auth",
        &write("same.toml", "k1"),
        &out.join("same"),
    );
    assert_failed(&ran, "login.0");
    assert!(
        ran.report.contains("repeats an earlier BEGIN"),
        "{}",
        ran.report
    );
    std::fs::remove_dir_all(&out).expect("clean");
}

/// `{env:NAME}`: a `BUSBAR_TEST_*` value a CI service leg exports, substituted at case load and never shown.
fn env_cases(dir: &Path, name: &str, settings: &str, observe: &str) -> PathBuf {
    let cases = dir.join(name);
    std::fs::write(
        &cases,
        format!("format = \"busbar.conformance.cases/1\"\nkind = \"export\"\n\n[image]\nformer_names = [\"ref-export\"]\n\n[[export]]\nname = \"the reference sink\"\n\n[[open]]\nname = \"settings from the job\"\nsettings = {settings}\nexpect = \"ok\"\nobserve = {observe}\n"),
    )
    .expect("cases");
    cases
}

fn run_env(image: &Path, cases: &Path, out: &Path, env: &[(&str, &str)]) -> Ran {
    let mut command = Command::new(RUNNER);
    command
        .arg("--image")
        .arg(image)
        .arg("--kind")
        .arg("export")
        .arg("--cases")
        .arg(cases)
        .arg("--out")
        .arg(out)
        .env_remove("BUSBAR_TEST_CONFORMANCE_UNSET");
    for (k, v) in env {
        command.env(k, v);
    }
    let output = command.output().expect("the runner starts");
    Ran {
        code: output.status.code(),
        verdict: std::fs::read_to_string(out.join("verdict.json")).unwrap_or_default(),
        report: std::fs::read_to_string(out.join("report.txt")).unwrap_or_default(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

#[test]
fn an_env_value_is_substituted_refused_when_unset_and_never_shown() {
    let out = scratch("env");
    let url = "https://127.0.0.1:9/zz-job-secret-77";
    // Substituted: the check declares the endpoint the job's value names.
    let set = env_cases(
        &out,
        "set.toml",
        "{ url = \"{env:BUSBAR_TEST_CONFORMANCE_URL}\" }",
        "{ endpoints = [{ op = \"fetch\", dest = \"https://127.0.0.1:9/zz-job-secret-77\" }] }",
    );
    let ran = run_env(
        &ref_export(),
        &set,
        &out.join("set"),
        &[("BUSBAR_TEST_CONFORMANCE_URL", url)],
    );
    assert_passed(&ran, &["open.0"]);
    // Never shown: a failing observation prints what it saw, with the value redacted to its name.
    let shown = env_cases(
        &out,
        "shown.toml",
        "{ url = \"{env:BUSBAR_TEST_CONFORMANCE_URL}\" }",
        "{ endpoints = [{ op = \"fetch\", dest = \"https://other.test/\" }] }",
    );
    let ran = run_env(
        &ref_export(),
        &shown,
        &out.join("shown"),
        &[("BUSBAR_TEST_CONFORMANCE_URL", url)],
    );
    assert_failed(&ran, "open.0");
    assert!(!ran.report.contains("zz-job-secret-77"), "{}", ran.report);
    assert!(!ran.verdict.contains("zz-job-secret-77"), "{}", ran.verdict);
    assert!(
        ran.report.contains("{env:BUSBAR_TEST_CONFORMANCE_URL}"),
        "{}",
        ran.report
    );
    // Unset: the case is refused naming the variable, never run with an empty string.
    let unset = env_cases(
        &out,
        "unset.toml",
        "{ url = \"{env:BUSBAR_TEST_CONFORMANCE_UNSET}\" }",
        "{}",
    );
    let ran = run_env(&ref_export(), &unset, &out.join("unset"), &[]);
    assert_failed(&ran, "open.0");
    assert!(
        ran.report.contains("BUSBAR_TEST_CONFORMANCE_UNSET"),
        "{}",
        ran.report
    );
    // Disallowed: a name outside BUSBAR_TEST_* refuses the whole file at parse.
    let other = env_cases(&out, "other.toml", "{ url = \"{env:HOME}\" }", "{}");
    let ran = run_env(&ref_export(), &other, &out.join("other"), &[]);
    assert_eq!(ran.code, Some(1), "{}\n{}", ran.verdict, ran.report);
    assert!(
        ran.verdict.contains(r#""status":"fail""#),
        "{}",
        ran.verdict
    );
    assert!(ran.verdict.contains("{env:HOME}"), "{}", ran.verdict);
    std::fs::remove_dir_all(&out).expect("clean");
}

/// `{env:BUSBAR_TEST_*}` in `needs.sockets` targets (a service leg's endpoint, TLS name and CA): substituted,
/// unset refused naming the variable, and a value never shown in a failure.
#[test]
fn socket_targets_take_job_values() {
    let out = scratch("env-sockets");
    let write = |name: &str, addr: &str| {
        let cases = out.join(name);
        std::fs::write(
            &cases,
            format!("format = \"busbar.conformance.cases/1\"\nkind = \"export\"\n\n[image]\nformer_names = [\"ref-export\"]\n\n[[export]]\nname = \"the reference sink\"\n\n[[open]]\nname = \"a socket target from the job\"\nexpect = \"ok\"\n\n[open.needs.sockets]\nlimits = {{ connect_ms = 1000, io_ms = 1000, live = 1, idle = 1, idle_lifetime_ms = 1000, read = 4096 }}\ntargets = [{{ instance = \"conformance\", addr = \"{addr}\" }}]\n"),
        )
        .expect("cases");
        cases
    };
    let cases = write("set.toml", "{env:BUSBAR_TEST_CONFORMANCE_ADDR}");
    let ran = run_env(
        &ref_export(),
        &cases,
        &out.join("set"),
        &[("BUSBAR_TEST_CONFORMANCE_ADDR", "127.0.0.1:65001")],
    );
    assert_passed(&ran, &["open.0"]);
    // A value the socket host refuses (not loopback): the failure names the variable, never the value.
    let ran = run_env(
        &ref_export(),
        &cases,
        &out.join("refused"),
        &[("BUSBAR_TEST_CONFORMANCE_ADDR", "192.0.2.77:5432")],
    );
    assert_failed(&ran, "open.0");
    assert!(!ran.report.contains("192.0.2.77"), "{}", ran.report);
    assert!(
        ran.report.contains("{env:BUSBAR_TEST_CONFORMANCE_ADDR}"),
        "{}",
        ran.report
    );
    let unset = write("unset.toml", "{env:BUSBAR_TEST_CONFORMANCE_UNSET}");
    let ran = run_env(&ref_export(), &unset, &out.join("unset"), &[]);
    assert_failed(&ran, "open.0");
    assert!(
        ran.report.contains("BUSBAR_TEST_CONFORMANCE_UNSET"),
        "{}",
        ran.report
    );
    std::fs::remove_dir_all(&out).expect("clean");
}
