// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The `plugins.fetch` refusal text: one writer, the 1.5.5 bullet list, on boot and on reload.

/// The refusal header literal is written exactly once in appbuild.rs, inside the one formatter
/// both the boot projection and the reload use, so the two refusals cannot drift apart again.
#[test]
fn plugins_fetch_refusal_has_one_writer() {
    let source = include_str!("../appbuild.rs");
    let literal = concat!("\"", "plugins.fetch failed:");
    let writers: Vec<usize> = source.match_indices(literal).map(|(at, _)| at).collect();
    assert_eq!(
        writers.len(),
        1,
        "the plugins.fetch refusal header must have one writer in appbuild.rs, found {}",
        writers.len()
    );
    let formatter = source
        .find("fn plugins_fetch_refusal")
        .expect("appbuild.rs must define the one plugins.fetch refusal formatter");
    let body_end = source[formatter..]
        .find("\n}\n")
        .map(|end| formatter + end)
        .expect("the plugins.fetch refusal formatter must have a body");
    assert!(
        (formatter..body_end).contains(&writers[0]),
        "the one plugins.fetch refusal header must be written inside plugins_fetch_refusal"
    );
}

/// The boot and reload refusal is the 1.5.5 bullet list: a header, then one bullet per failed
/// target in the order the fetch reported them.
#[test]
fn plugins_fetch_refusal_is_the_1_5_5_bullet_list() {
    let errors: Vec<String> = vec!["a".into(), "b".into()];
    assert_eq!(
        super::plugins_fetch_refusal(&errors),
        "plugins.fetch failed:\n  - a\n  - b"
    );
    assert_eq!(
        super::plugins_fetch_refusal(&["no composition root installed the plugins fetch"]),
        "plugins.fetch failed:\n  - no composition root installed the plugins fetch"
    );
}

#[test]
fn reload_miss_warning_does_not_claim_an_artifact_was_present() {
    let dir = crate::tests::tmp_plugin_dir("fetch-reload-warning");
    let path = dir.join("warning.log");
    let file = std::fs::File::create(&path).unwrap();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_target(false)
        .with_ansi(false)
        .with_writer(move || file.try_clone().unwrap())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        super::warn_plugin_fetch_reload_miss("https://example.invalid/plugin.tar.gz", "missing");
    });
    let log = std::fs::read_to_string(&path).unwrap();
    assert!(log.contains("BUSBAR-6001"), "{log}");
    assert!(log.contains("plugins.fetch: miss on reload"), "{log}");
    assert!(!log.contains("keeping"), "{log}");
    assert!(
        log.contains("https://example.invalid/plugin.tar.gz"),
        "{log}"
    );
    assert!(log.contains("missing"), "{log}");
    let _ = std::fs::remove_dir_all(dir);
}

/// THREAT_MODEL.md:288-291 ("plugin fetch runs only when plugins are enabled"): a configuration
/// that lists `plugins.fetch` entries with `plugins.enabled: false` fetches nothing. The fetch
/// pass answers `Ok` without creating `plugins.dir` or reaching for the root's fetch (the gate
/// `!plugins.enabled || plugins.fetch.is_empty()` in `fetch_for_read`, the same condition boot's
/// `bootstrap_store_inputs` and the build's `wants_fetch` test). The control: the same entries
/// with plugins enabled enter the fetch, which this kernel binary (no composition root fetch)
/// refuses in the `plugins.fetch` words.
#[test]
fn a_plugins_fetch_list_with_plugins_disabled_fetches_nothing() {
    let root = std::env::temp_dir().join(format!(
        "busbar-plugins-fetch-disabled-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let dir = root.join("plugins");
    let plugins = |enabled: bool| -> crate::config::PluginsCfg {
        busbar_contract::yaml::from_str(&format!(
            "enabled: {enabled}\ndir: {dir:?}\nfetch:\n  - url: https://fixtures.example/never-fetched.tar.gz\n"
        ))
        .expect("a plugins block")
    };

    let disabled = plugins(false);
    assert!(!disabled.enabled);
    assert_eq!(disabled.fetch.len(), 1, "the entry is listed");
    assert_eq!(
        super::fetch_for_read(&disabled, &[]),
        Ok(()),
        "plugins disabled: the listed entry is not fetched"
    );
    assert!(
        !dir.exists(),
        "plugins disabled: the fetch never prepared plugins.dir"
    );

    let enabled = plugins(true);
    let entered = super::fetch_for_read(&enabled, &[]);
    assert!(
        entered
            .as_ref()
            .is_err_and(|refused| refused.starts_with("plugins.fetch")),
        "plugins enabled: the same entry enters the fetch: {entered:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}
