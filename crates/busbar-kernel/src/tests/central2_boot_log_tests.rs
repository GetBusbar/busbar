// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#[test]
fn the_registry_build_keeps_the_preflights_boot_lines_in_order() {
    use tracing_subscriber::layer::SubscriberExt as _;
    let dir = crate::tests::tmp_plugin_dir("boot-lines");
    let skip = crate::tests::skipped_in(
        "lines.tar.gz",
        "acme-lines",
        "lines",
        crate::tests::UNSIGNED_SKIPPED,
    );
    let lines = |enabled: bool,
                 rows: &[busbar_contract::plugin_rows::Row],
                 skipped: &[busbar_contract::plugin_rows::Skipped]| {
        let path = dir.join("captured.log");
        let file = std::fs::File::create(&path).unwrap();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .without_time()
                .with_level(false)
                .with_target(false)
                .with_ansi(false)
                .with_writer(move || file.try_clone().unwrap()),
        );
        tracing::subscriber::with_default(subscriber, || {
            if enabled {
                super::log_scanned_rows(rows, skipped, &[], &dir.to_string_lossy());
            } else {
                super::log_build(super::BuildNote::Off, &dir.to_string_lossy());
            }
        });
        std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .filter(|m| m.starts_with("plugin"))
            .map(|m| m.trim_end().to_owned())
            .collect::<Vec<_>>()
    };
    let d = dir.to_string_lossy().into_owned();
    let off = lines(false, &[], &[]);
    assert_eq!(
        off,
        ["plugins: disabled (plugins.enabled is false; tarballs in the directory are inert)"]
    );
    let skipped = lines(true, &[], &[skip]);
    assert_eq!(skipped.len(), 2, "{skipped:?}");
    assert_eq!(
        skipped[0],
        format!("plugins: enabled dir={d} loadable=0 skipped=1")
    );
    assert!(
        skipped[1].starts_with("plugin present but NOT loaded (trust policy) ")
            && skipped[1].contains("plugin=acme-lines")
            && skipped[1].contains("lines.tar.gz"),
        "{skipped:?}"
    );

    let allowed = lines(
        true,
        &[crate::tests::dropped(
            "acme-lines",
            "lines",
            busbar_contract::kinds::codes::STORE,
        )],
        &[],
    );
    assert_eq!(allowed.len(), 2, "{allowed:?}");
    assert_eq!(
        allowed[0],
        format!("plugins: enabled dir={d} loadable=1 skipped=0")
    );
    assert!(
        allowed[1].starts_with(
            "plugin validated as UNVERIFIED (permitted by an explicit plugins.trust opt-in) "
        ) && allowed[1].contains("plugin=acme-lines"),
        "{allowed:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// BUSBAR-6002: a plugin present but skipped by the trust policy is logged at warn under 6002, naming the
/// plugin and its file.
#[test]
fn the_plugin_skipped_trust_policy_diagnostic_is_logged_with_busbar_6002() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    let dir = crate::tests::tmp_plugin_dir("boot-6002");
    let skip = crate::tests::skipped_in(
        "lines.tar.gz",
        "acme-lines",
        "lines",
        crate::tests::UNSIGNED_SKIPPED,
    );
    super::log_scanned_rows(&[], &[skip], &[], &dir.to_string_lossy());
    let logged = lines.with("BUSBAR-6002");
    assert_eq!(logged.len(), 1, "{:?}", lines.all());
    assert_eq!(logged[0].level, tracing::Level::WARN);
    assert!(logged[0].text.contains("acme-lines"), "{logged:?}");
    assert!(logged[0].text.contains("lines.tar.gz"), "{logged:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// BUSBAR-6003: a plugin loaded on an explicit `plugins.trust` opt-in is logged at warn under 6003 as
/// UNVERIFIED, naming the plugin.
#[test]
fn the_plugin_loaded_unverified_diagnostic_is_logged_with_busbar_6003() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    let dir = crate::tests::tmp_plugin_dir("boot-6003");
    let allowed =
        crate::tests::dropped("acme-lines", "lines", busbar_contract::kinds::codes::STORE);
    super::log_scanned_rows(&[allowed], &[], &[], &dir.to_string_lossy());
    let logged = lines.with("BUSBAR-6003");
    assert_eq!(logged.len(), 1, "{:?}", lines.all());
    assert_eq!(logged[0].level, tracing::Level::WARN);
    assert!(logged[0].text.contains("UNVERIFIED"), "{logged:?}");
    assert!(logged[0].text.contains("acme-lines"), "{logged:?}");
    assert!(
        lines.with("BUSBAR-6002").is_empty(),
        "an opted-in plugin is not a skipped one"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// BUSBAR-6011: a persisted first-party floor that cannot be read is warned under 6011 with its reason, and the
/// boot goes on (the note is the build's whole consequence: nothing is refused).
#[test]
fn an_unreadable_firstparty_floor_boots_with_no_floor_and_warns_busbar_6011() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    super::log_build(
        super::BuildNote::FloorUnreadable("the floor file is not valid JSON"),
        "plugins",
    );
    let logged = lines.with("BUSBAR-6011");
    assert_eq!(logged.len(), 1, "{:?}", lines.all());
    assert_eq!(logged[0].level, tracing::Level::WARN);
    assert!(
        logged[0].text.contains("the floor file is not valid JSON"),
        "{logged:?}"
    );
}

/// BUSBAR-6012: a first-party floor that cannot be persisted is warned under 6012 with the OS error.
#[test]
fn an_unwritable_firstparty_floor_warns_busbar_6012() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    let refused = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "read-only floor path");
    super::log_build(super::BuildNote::FloorUnwritable(&refused), "plugins");
    let logged = lines.with("BUSBAR-6012");
    assert_eq!(logged.len(), 1, "{:?}", lines.all());
    assert_eq!(logged[0].level, tracing::Level::WARN);
    assert!(
        logged[0].text.contains("read-only floor path"),
        "{logged:?}"
    );
}
