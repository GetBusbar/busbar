// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The engine core third-party suites run as their authors define them (conformance-integrity
//! findings M1-M4): no check subset, no changed timeout, no excluded case, no allow-list and no
//! verdict remap in OUR harness. These read the real tree; they judge our plumbing, not the suites.

use super::repo_root;

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// The argument list of the testssl invocation in `scripts/release/tls_assess.py`.
fn testssl_argv(source: &str) -> Vec<String> {
    let start = source
        .find("subprocess.run([testssl")
        .expect("tls_assess.py invokes testssl through subprocess.run([testssl, ...])");
    let rest = &source[start + "subprocess.run([".len()..];
    let end = rest.find(']').expect("the testssl argument list closes");
    rest[..end]
        .split(',')
        .map(|w| w.trim().trim_matches('"').to_string())
        .filter(|w| !w.is_empty())
        .collect()
}

/// M1: testssl runs its default full check set. Only output and connection options are ours;
/// any check-selecting option (`-p -E -S -P -h -U`, `--protocols`, ...) narrows the upstream run.
#[test]
fn testssl_runs_its_default_check_set() {
    const OUTPUT_ONLY: [&str; 5] = ["--wide", "--ip", "--warnings", "--color", "--jsonfile"];
    let argv = testssl_argv(&read("scripts/release/tls_assess.py"));
    let narrowing: Vec<&String> = argv
        .iter()
        .filter(|w| w.starts_with('-') && !OUTPUT_ONLY.contains(&w.as_str()))
        .collect();
    assert!(
        narrowing.is_empty(),
        "tls_assess.py narrows testssl's default check set with {narrowing:?}"
    );
}

#[test]
fn the_testssl_argv_reader_sees_a_subset() {
    let planted = "subprocess.run([testssl, \"--wide\", \"-p\", \"-E\", \"--jsonfile\", str(js)])";
    assert_eq!(
        testssl_argv(planted),
        ["testssl", "--wide", "-p", "-E", "--jsonfile", "str(js)"]
    );
}

/// M1: the tls verdict is testssl's own severity counts; our tls-assert.json assertions are a
/// separate result labelled origin `ours`, and the registry no longer claims a testssl grade.
#[test]
fn the_tls_verdict_is_testssls_severity_counts_and_ours_is_separate() {
    let tls = read("testing/tls-conformance/tls.sh");
    assert!(
        tls.contains("\"severity\""),
        "tls.sh does not count testssl's own severities"
    );
    assert!(
        tls.contains("\"origin\": \"ours\""),
        "tls.sh does not label the tls-assert.json result origin `ours`"
    );
    assert!(
        !tls.contains(
            "|| why+=(\"the control leg failed: a known-good nginx did not meet the assertions"
        ),
        "our tls-assert.json assertions still decide the third-party tls verdict"
    );
    let registry = read("conformance/registry.toml");
    assert!(
        !registry.contains("testssl.sh grade"),
        "conformance/registry.toml still describes the tls suite as a testssl.sh grade"
    );
}

/// M3: h2spec runs with its own default timeout, the control has no allow-list, and the dead
/// expected-failure rig is gone.
#[test]
fn h2spec_runs_with_upstream_defaults_and_no_allow_list() {
    let h2 = read("testing/h2-conformance/h2spec.sh");
    assert!(
        !h2.contains("--timeout"),
        "h2spec.sh overrides h2spec's timeout"
    );
    assert!(
        !h2.contains("CONTROL_KNOWN"),
        "h2spec.sh grades the control against an allow-list"
    );
    for dead in [
        "testing/h2-conformance/baselines",
        "testing/h2-conformance/broken",
        "testing/h2-conformance/scripts",
        "testing/h2-conformance/bin",
    ] {
        assert!(
            !repo_root().join(dead).exists(),
            "{dead}: the unused expected-failure rig is still in the tree"
        );
    }
}

/// M4: the upstream TLSfuzzer script runs every case it defines; none is excluded.
#[test]
fn tlsfuzzer_excludes_no_upstream_case() {
    let adapter = read("testing/tls-conformance/tlsfuzzer.py");
    assert!(
        !adapter.contains("EXCLUDED"),
        "tlsfuzzer.py excludes upstream cases"
    );
    assert!(
        adapter.contains("\"check sigalgs in cert request\""),
        "tlsfuzzer.py does not run the upstream case `check sigalgs in cert request`"
    );
}

/// M2: OIDF results are reported as the suite reports them. Only PASSED passes, for the subject
/// and the control; SKIPPED and REVIEW are not passes; owner sign-off is an annotation only.
#[test]
fn oidf_counts_only_passed_as_a_pass() {
    let oidf = read("testing/oidf-conformance/oidf.py");
    assert!(
        oidf.contains("GOOD = (\"PASSED\",)"),
        "the OIDF control accepts results other than PASSED"
    );
    assert!(
        !oidf.contains("len(passed) + len(skipped)"),
        "SKIPPED or owner-signed REVIEW modules are counted as passes"
    );
    assert!(
        !oidf.contains("m not in owner_ok"),
        "an owner-signed REVIEW module is taken out of the not-passed results"
    );
    assert!(
        oidf.contains("status = \"fail\" if (review or warned or red or skipped or not rows)"),
        "a SKIPPED module does not fail the OIDF verdict"
    );
    let registry = read("conformance/registry.toml");
    assert!(
        !registry.contains("standard = \"OpenID Foundation OAuth2 conformance suite\""),
        "oidf-oauth2 is labelled an OAuth2 suite; it is the FAPI 2.0 plan's plain_oauth variant"
    );
}
