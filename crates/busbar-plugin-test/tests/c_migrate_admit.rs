// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-MIGRATE-ADMIT (ABI-MIN3-INTERFACE §14): MIGRATE-ON-BOOT: a store fixture's `open` calling `migrate_admit(2)`
//! with no at-rest key is REFUSED and nothing is written.
//!
//! The boot's store open (busbar root::min3_boot `BootstrapSteps`, step 2b) turns the walk's at-rest verdict into
//! the open's `StoreMigrationAdmission` (a resolved key admits, no key does not) and refuses the boot with core's
//! own text when the store's gate was refused; the verdict half runs as busbar
//! `root::min3_boot::tests::the_recoverable_gate_sees_the_walks_at_rest_key_while_the_store_opens`. This arm is
//! the store half over the real registry: the same admission handed to a store's `open`.

/// With no at-rest key the admission refuses a positive count: the store's `open` gets REFUSED R_CONFIG from
/// `migrate_admit(2)`, returns it before its first data write, so the registry refuses the open as CONFIG, keeps
/// no settled answer and no applied entry, and the store wrote nothing. The same open with a key is admitted.
#[cfg(feature = "test-seal")]
#[test]
fn migrate_admit_without_an_at_rest_key_is_refused() {
    use std::sync::Arc;

    use busbar_plugin_abi::fail::refused::R_CONFIG;
    use busbar_plugin_abi::host_side::entry::StoreMigrationAdmission;
    use busbar_plugin_loader::instance::OpenError;

    let h = crate::min3_store::booted(
        crate::min3_store::inline::PLUGIN.plugin(),
        busbar_plugin_test::FakeNeeds::new(),
    );

    let mut spec = h.spec(
        "no-key",
        br#"{"id":"migrate-admit-no-key","recovery":2,"settle":true}"#,
    );
    let no_key = Arc::new(StoreMigrationAdmission::new(false));
    spec.store_migration = Some(Arc::clone(&no_key));
    match h.open_spec(&spec) {
        Err(OpenError::Config { code, .. }) => assert_eq!(code, R_CONFIG),
        Err(other) => panic!("the refused gate refuses the open as CONFIG: {other:?}"),
        Ok(_) => panic!("a store with two recoverable rows opened with no at-rest key"),
    }
    assert_eq!(
        no_key.first_refused(),
        Some(2),
        "the gate refused the store's count"
    );
    assert!(
        h.settled("no-key").is_none(),
        "a refused open settles nothing"
    );
    let seen = crate::min3_store::counts("migrate-admit-no-key");
    assert_eq!(seen.built, 0, "the open returned before building the store");
    assert_eq!(seen.commits, 0, "nothing is written");
    assert_eq!(seen.info, 0, "no store adapter is constructed");

    let mut spec = h.spec("keyed", br#"{"id":"migrate-admit-keyed","recovery":2}"#);
    let keyed = Arc::new(StoreMigrationAdmission::new(true));
    spec.store_migration = Some(Arc::clone(&keyed));
    drop(
        h.open_spec(&spec)
            .expect("a configured at-rest key admits the store's recoverable rows"),
    );
    assert_eq!(keyed.first_refused(), None);
    assert_eq!(crate::min3_store::counts("migrate-admit-keyed").built, 1);
}
