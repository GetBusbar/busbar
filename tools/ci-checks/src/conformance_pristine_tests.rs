// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The engine core third-party suites run as their authors define them (conformance-integrity
//! findings M2): no check subset, no changed timeout, no excluded case, no allow-list and no
//! verdict remap in OUR harness. These read the real tree; they judge our plumbing, not the suites.

use super::repo_root;

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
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
