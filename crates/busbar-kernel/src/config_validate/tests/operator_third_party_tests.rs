// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OPERATOR-FROM-ADMITTED-AUTH R8/R9: a row that states the operator fact but is not first-party
//! never becomes the operator. Referenced, the config is refused by name; unreferenced, it is inert
//! and boot continues with its audit row. The words are process-global (nextest runs each test in
//! its own process).

use busbar_contract::auth_calls::OperatorClaim;
use busbar_kernel_identity::operator::{Judged, OperatorBinding};

const NOT_FIRST_PARTY: &str = "which states the operator credential but is not first-party";

fn rogue() -> OperatorClaim {
    OperatorClaim {
        provider: "rogue-op".to_owned(),
        canonical: "busbar-auth-rogue-op".to_owned(),
        principal: "admin".to_owned(),
        first_party: false,
        version: "9.9.9".to_owned(),
        signer: "acme".to_owned(),
    }
}

fn install_inert() {
    crate::preflight::install_operator(OperatorBinding::Bound(Judged {
        words: Ok(None),
        inert: vec![rogue()],
    }));
}

/// Both root listeners state their plaintext acceptance (BUSBAR-3172 stays in force: a listener with
/// neither TLS nor an acceptance is refused before the claimant rule is reached).
const LISTENER_ACCEPTANCES: &str =
    "listen_insecure_transport: { accept: [plaintext], reason: \"fixture\" }\n\
     admin_listen_insecure_transport: { accept: [plaintext], reason: \"fixture\" }\n";

fn errors_of(yaml: &str) -> Vec<String> {
    let yaml = format!("{LISTENER_ACCEPTANCES}{yaml}");
    let deploy = crate::config::deploy_from_yaml_str(&yaml, &crate::config::Grammar::empty())
        .expect("the config parses");
    let cfg = crate::config::resolve(&deploy, &std::collections::HashMap::new())
        .expect("the config resolves");
    super::validate(&cfg).err().unwrap_or_default()
}

/// The installed operator words and the held audit rows are process-global, so each walk runs in a
/// fresh child process of this test binary that runs only that test (`own_process`), never serialised,
/// reset or relaxed. `name` is the test's own name inside this module.
fn own_process(name: &str, walk: impl FnOnce()) {
    const OWN_PROCESS: &str = "BUSBAR_OPERATOR_THIRD_PARTY_OWN_PROCESS";
    let path = module_path!().split_once("::").map_or("", |(_, rest)| rest);
    let full = format!("{path}::{name}");
    if std::env::var_os(OWN_PROCESS).is_some_and(|child| *child == *full) {
        walk();
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args(["--exact", &full, "--test-threads=1", "--nocapture"])
        .env(OWN_PROCESS, &full)
        .output()
        .expect("run this test in its own process");
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed"),
        "{full} in its own process: {}\n{stdout}\n{stderr}",
        out.status
    );
}

#[test]
fn a_referenced_third_party_claimant_is_refused_by_name() {
    own_process(
        "a_referenced_third_party_claimant_is_refused_by_name",
        referenced_walk,
    );
}

#[test]
fn an_unreferenced_third_party_claimant_boots_with_its_audit_row() {
    own_process(
        "an_unreferenced_third_party_claimant_boots_with_its_audit_row",
        unreferenced_walk,
    );
}

fn referenced_walk() {
    install_inert();
    for yaml in [
        "identity-providers:\n  idp: { module: rogue-op }\n",
        "auth:\n  chain: [idp]\nidentity-providers:\n  idp: { module: busbar-auth-rogue-op }\n",
    ] {
        let errors = errors_of(yaml);
        assert!(
            errors
                .iter()
                .any(|e| e.contains(NOT_FIRST_PARTY) && e.contains("rogue-op")),
            "{yaml:?}: refused naming the row: {errors:?}"
        );
    }
}

fn unreferenced_walk() {
    install_inert();
    let errors = errors_of("identity-providers:\n  idp: { module: some-idp }\n");
    assert!(
        errors.iter().all(|e| !e.contains(NOT_FIRST_PARTY)),
        "an unreferenced claimant is inert, not refused: {errors:?}"
    );
    let held = crate::audit::auditlog::held_operator_rows();
    assert!(
        held.iter()
            .any(|row| row.starts_with("auth.operator.inert ") && row.contains("rogue-op")),
        "the inert claimant leaves its audit row: {held:?}"
    );
}
