// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings boot reads for itself: the log filter, listener TLS under `--validate`, what caller connections
//! need, and the exit status of a drain.

use busbar_host::errors::Refusal;

const BASE: &str = "config_version: 1\nlisten: \"127.0.0.1:1\"\n";

fn settled(rest: &str) -> busbar_config::Settled {
    busbar_config::load::read(&format!("{BASE}{rest}")).expect("the document settles")
}

#[test]
fn a_log_filter_reads_as_documented() {
    for (raw, level) in [
        ("", Some(3)),
        ("  ", Some(3)),
        ("off", Some(0)),
        ("0", Some(0)),
        ("ERROR", Some(1)),
        ("2", Some(2)),
        ("info", Some(3)),
        ("debug", Some(4)),
        ("5", Some(5)),
        ("busbar=debug,hyper=warn", Some(4)),
        ("warn,busbar=trace", Some(5)),
        ("hyper=trace", Some(3)),
        ("warn,busbar::request=debug", Some(2)),
        ("busbar", None),
        ("debgu", None),
        ("6", None),
        ("+3", None),
        ("info,debug", None),
        ("=debug", None),
        ("[forward]=debug", None),
        ("info,", None),
    ] {
        assert_eq!(super::log_level(raw), level, "{raw:?}");
    }
}

#[test]
fn the_documents_log_level_may_be_a_word_or_a_number() {
    assert_eq!(settled("log: off\n").log().as_deref(), Some("off"));
    assert_eq!(settled("log: 1\n").log().as_deref(), Some("1"));
    assert_eq!(settled("").log(), None);
}

#[test]
fn a_transport_that_does_not_open_is_named_with_its_own_words() {
    let line = super::unopened("fixture", &Refusal::new(9007, "no such entry point"));
    assert!(
        line.contains("`fixture`") && line.contains("no such entry point"),
        "{line}"
    );
}

#[test]
fn only_a_drain_that_lost_no_money_is_safe_to_restart() {
    let audit = "shutdown ended with unpersisted plane audit rows";
    assert_eq!(super::drain_status(audit, false), 75);
    assert_eq!(super::drain_status(audit, true), 70);
    for why in [
        "money writer ended shutdown with unbilled cells",
        "the audit notary or the money writer did not finish within shutdown deadline",
        "a reason nobody has listed",
    ] {
        assert_eq!(super::drain_status(why, false), 70, "{why}");
    }
}

#[test]
fn listener_tls_is_judged_without_a_secret_plugin() {
    let judged = |tls: &str| super::check_listeners(&settled(tls));
    let absent =
        judged("tls:\n  cert: {file: /nonexistent/c.pem}\n  key: {file: /nonexistent/k.pem}\n");
    assert_eq!(absent.len(), 1, "{absent:?}");
    assert!(
        absent[0].contains("TLS configuration error for '127.0.0.1:1'")
            && absent[0].contains("/nonexistent/c.pem"),
        "{absent:?}"
    );

    // A reference a secret plugin serves is left out; the one beside it is still read.
    let served = "{module: vault, settings: {path: tls}}";
    assert!(judged(&format!("tls:\n  cert: {served}\n  key: {served}\n")).is_empty());
    let beside = judged(&format!(
        "tls:\n  cert: {served}\n  key: {{file: /nonexistent/k.pem}}\n"
    ));
    assert_eq!(beside.len(), 1, "{beside:?}");
    assert!(beside[0].contains("/nonexistent/k.pem"), "{beside:?}");

    // An unset `${VAR}` is required at runtime, not here.
    let dir = "${BUSBAR_BOOT_SETTINGS_TESTS_UNSET}";
    let unset = judged(&format!(
        "tls:\n  cert: {{file: \"{dir}/c.pem\"}}\n  key: {{file: \"{dir}/k.pem\"}}\n"
    ));
    assert!(unset.is_empty(), "{unset:?}");
    assert!(judged("").is_empty());
}

#[test]
fn caller_connections_refuse_a_missing_setting_by_name() {
    let refused = |rest: &str| {
        super::caller_connections(
            &settled(rest),
            None,
            Vec::new(),
            std::collections::BTreeSet::new(),
            None,
        )
        .expect_err("refused")
    };
    let key = std::env::temp_dir().join(format!("busbar-boot-settings-{}", std::process::id()));
    std::fs::write(&key, [7u8; 32]).expect("write the signing key");
    let auth = format!("auth: {{signing_key: {{file: {:?}}}}}\n", key.display());
    let no_key = refused("public_url: \"https://busbar.example\"\n");
    let no_url = refused(&auth);
    let no_store = refused(&format!("{auth}public_url: \"https://busbar.example\"\n"));
    let _ = std::fs::remove_file(&key);
    assert!(no_key.contains("`auth.signing_key`"), "{no_key}");
    assert!(no_url.contains("`public_url`"), "{no_url}");
    assert!(no_store.contains("`store:`"), "{no_store}");
}

/// A verify-only key that is refused hides no fault of the signing key, and a signing key is refused once.
#[test]
fn every_signing_key_is_judged_whatever_is_refused_of_another() {
    let refused = |key: &std::path::Path| {
        let older = "[{module: nowhere, settings: {}}]";
        let rest = format!(
            "auth: {{chain: [anonymous], signing_key: {{file: {:?}}}, signing_keys_verify_only: {older}}}\n",
            key.display()
        );
        super::check_subsystems(&[], false, &[], &settled(&rest)).0
    };
    let base = std::env::var_os("TMPDIR").map_or_else(
        || std::path::PathBuf::from("/tmp"),
        std::path::PathBuf::from,
    );
    let short = base.join(format!("busbar-boot-short-key-{}", std::process::id()));
    std::fs::write(&short, [7u8; 8]).expect("write the short key");
    let said = refused(&short);
    let _ = std::fs::remove_file(&short);
    for want in [
        "'nowhere' is not admitted",
        "auth.signing_key must resolve to a 32-byte",
    ] {
        assert!(said.iter().any(|why| why.contains(want)), "{said:?}");
    }
    let said = refused(std::path::Path::new("/nonexistent/signing.key"));
    let of_it = |why: &&String| why.starts_with("auth.signing_key") && !why.contains("verify_only");
    assert_eq!(said.iter().filter(of_it).count(), 1, "{said:?}");
}
