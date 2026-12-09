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
    super::own_process::own_process(module_path!(), name, walk);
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

/// BUSBAR-3030 (PD-ERR1): validating a configuration that references no non-first-party operator
/// claimant warns the code naming the inert row, and the configuration is not refused for it.
#[test]
fn err_busbar_3030_an_unreferenced_third_party_claimant_logs_the_code() {
    own_process(
        "err_busbar_3030_an_unreferenced_third_party_claimant_logs_the_code",
        inert_code_walk,
    );
}

fn inert_code_walk() {
    #[derive(Clone, Default)]
    struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    install_inert();
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::WARN)
        .finish();
    let errors = tracing::subscriber::with_default(subscriber, || {
        errors_of("identity-providers:\n  idp: { module: some-idp }\n")
    });
    assert!(
        errors.iter().all(|e| !e.contains(NOT_FIRST_PARTY)),
        "an unreferenced claimant is inert, not refused: {errors:?}"
    );
    let logged = String::from_utf8(lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone())
        .expect("UTF-8 log lines");
    assert_eq!(
        crate::diagnostics::CONFIG_OPERATOR_INERT
            .banner()
            .to_string(),
        "BUSBAR-3030"
    );
    let coded: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("diag=BUSBAR-3030"))
        .collect();
    assert_eq!(coded.len(), 1, "one inert-claimant warning: {logged}");
    assert!(coded[0].contains("WARN"), "{logged}");
    assert!(
        coded[0].contains("row=rogue-op"),
        "the warning names the inert row: {logged}"
    );
}

#[test]
fn an_auth_plugin_stating_the_operator_credential_but_not_first_party_is_inert_busbar_3030() {
    own_process(
        "an_auth_plugin_stating_the_operator_credential_but_not_first_party_is_inert_busbar_3030",
        inert_advisory_walk,
    );
}

fn inert_advisory_walk() {
    #[derive(Clone, Default)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    install_inert();
    let sink = Sink::default();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let errors = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        errors_of("identity-providers:\n  idp: { module: some-idp }\n")
    });
    assert!(
        errors.iter().all(|e| !e.contains(NOT_FIRST_PARTY)),
        "an unreferenced claimant is inert, not refused: {errors:?}"
    );
    let text = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert_eq!(
        text.matches("diag=BUSBAR-3030").count(),
        1,
        "the inert claimant raises one BUSBAR-3030 advisory: {text:?}"
    );
    assert!(text.contains("rogue-op"), "{text:?}");
}
