// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TEST-KIT TESTS AS DATA, end to end: what a plugin's former busbar-plugin-test tests become in its cases file,
//! run by `busbar-plugin-conformance` over the engine's reference images (busbar-plugin-test's example cdylibs).
//!
//! - the R131 source scan (`[source]`): a clean tree passes, a tree with an `unsafe` token in test code fails;
//! - exact request bytes and port facts (`[[deliver]]`, `observe.fetches`, `port.streams`, `observe.endpoints`):
//!   the reference sink's POSTs pass byte for byte, one wrong byte fails;
//! - a hosted login (`[[login]]`): BEGIN's redirect and the sealed STATE carried into COMPLETE pass, a wrong
//!   subject fails; a login-only image states `suite_exempt` and its reason is in the verdict;
//! - the wipe proof (`observe.wipe`, `{canary}`): on Linux the canary custody handed over is gone after the case;
//!   elsewhere the case fails as not provable, never passes.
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
}

fn run(image: &Path, kind: &str, cases: &Path, out: &Path) -> Ran {
    let output = Command::new(RUNNER)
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
    assert_passed(&ran, &["login.0", "login.1"]);
    assert!(ran.verdict.contains("suite is exempt"), "{}", ran.verdict);
    let wrong = run(
        &ref_login(),
        "auth",
        &data("ref-login-wrong.toml"),
        &out.join("wrong"),
    );
    assert_failed(&wrong, "login.0");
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
                "format = \"busbar.conformance.cases/1\"\nkind = \"export\"\n\n[image]\nformer_names = [\"ref-export\"]\n\n[[export]]\nname = \"the reference sink\"\n\n[[deliver]]\nname = \"cancelled mid-POST\"\nsettings = {{ url = \"http://127.0.0.1:9/ingest\" }}\nneeds.park = {{ method = \"POST\", url = \"{park_url}\" }}\n\n[[deliver.steps]]\nstream = 1\nlines = ['{{\"a\":1}}']\nexpect = \"cancelled\"\n"
            ),
        )
        .expect("cases");
        cases
    };
    let parked = write("parked.toml", "http://127.0.0.1:9/ingest");
    let ran = run(&ref_export(), "export", &parked, &out.join("parked-out"));
    assert_passed(&ran, &["deliver.0"]);
    let elsewhere = write("elsewhere.toml", "http://127.0.0.1:9/other");
    let ran = run(
        &ref_export(),
        "export",
        &elsewhere,
        &out.join("elsewhere-out"),
    );
    assert_failed(&ran, "deliver.0");
    std::fs::remove_dir_all(&out).expect("clean");
}
