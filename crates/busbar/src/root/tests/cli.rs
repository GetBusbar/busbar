// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{early_cli_flags_of, render_help, Argv};

#[test]
fn the_list_plugins_header_heads_the_row_formats_columns() {
    let names = [
        "FILE",
        "NAME",
        "ALIAS",
        "KIND",
        "VERSION",
        "SIGNATURE",
        "STATUS",
    ];
    let values = [
        "demo.tar.gz",
        "inventory",
        "example",
        "store",
        "1.2.3",
        "trusted",
        "ready",
    ];
    let row = super::PluginInventoryRow(values).to_string();
    for (heading, value) in names.into_iter().zip(values) {
        assert_eq!(
            row.find(value).expect("row has the value"),
            super::LIST_PLUGINS_HEADER
                .find(heading)
                .expect("header has the heading"),
            "{heading}"
        );
    }
}

#[test]
fn the_default_distributions_help_is_byte_identical() {
    assert_eq!(
        render_help("<VERSION>"),
        include_str!(
            "../../../../../testing/shadow-oracle/fixtures/law0/help-default-build-1.6.0.txt"
        )
    );
}

#[test]
fn list_plugins_refuses_a_config_that_exists_but_cannot_be_parsed() {
    let dir = std::env::temp_dir().join(format!("busbar-listplugins-3016-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let broken = dir.join("config.yaml");
    std::fs::write(&broken, "plugins: [this is: not: valid\n  - {\n").unwrap();
    let refused = super::list_plugins_config(&broken, None, false);
    let absent = super::list_plugins_config(&dir.join("absent.yaml"), None, false);
    std::fs::remove_dir_all(&dir).ok();
    let message = refused.expect_err("a broken config must refuse, not inventory the default dir");
    assert!(message.contains("BUSBAR-3016"), "{message}");
    assert!(absent.is_ok(), "no config file is a bare inventory");
}

fn parsed(words: &[&str]) -> Argv {
    Argv::parse(words.iter().copied())
}

/// WP1-GAP r3 §1.3, B-N9 and B2: `--stdio` with a value, twice, beside an exiting command or beside
/// a principal transition is a usage refusal (exit 2), decided by the early arms.
#[test]
fn stdio_argument_rules_refuse_with_usage() {
    for words in [
        &["--stdio=mcp"][..],
        &["--stdio", "--stdio"],
        &["--stdio", "--help"],
        &["--help", "--stdio"],
        &["--stdio", "-h"],
        &["--stdio", "--version"],
        &["--stdio", "--validate"],
        &["--stdio", "--list-plugins"],
        &["--stdio", "--generate-signing-key"],
        &[
            "--stdio",
            "--principal-transition",
            "-",
            "--transition-action",
            "inspect",
        ],
    ] {
        assert_eq!(early_cli_flags_of(&parsed(words)), Some(2), "{words:?}");
    }
    for words in [
        &["--stdio"][..],
        &["--stdio", "-c", "config.yaml"],
        &["--stdio", "--providers", "providers.yaml"],
    ] {
        let argv = parsed(words);
        assert!(argv.stdio, "{words:?}");
        assert_eq!(early_cli_flags_of(&argv), None, "{words:?} serves");
        assert_eq!(
            super::ordinary_cli_flags_of(&argv),
            None,
            "{words:?} serves"
        );
    }
    assert!(!parsed(&[]).stdio);
}

/// B-N1 and B2: the informational arms answer from the early group, before anything is scanned or
/// read, so a configuration path that does not exist cannot change their answer.
#[test]
fn help_version_and_signing_key_touch_no_file() {
    let absent = std::env::temp_dir().join(format!(
        "busbar-early-arms-{}/no/such/config.yaml",
        std::process::id()
    ));
    let absent = absent.to_str().expect("a UTF-8 temp path");
    for arm in [
        "--help",
        "-h",
        "--version",
        "-V",
        "--build-info",
        "--generate-signing-key",
    ] {
        assert_eq!(
            early_cli_flags_of(&parsed(&["-c", absent, arm])),
            Some(0),
            "{arm}"
        );
    }
    assert!(!std::path::Path::new(absent).exists());
    for late in ["--validate", "--list-plugins", "--print-metadata-blocklist"] {
        assert_eq!(
            early_cli_flags_of(&parsed(&[late])),
            None,
            "{late} reads the start grammar"
        );
    }
}

/// B-N10: the retired `--mcp-stdio` spelling is an unknown argument like any other; core holds no
/// plugin flag, and the unknown-argument refusal stays in the late group (B2).
#[test]
fn an_unknown_flag_gets_the_generic_refusal() {
    let argv = parsed(&["--mcp-stdio"]);
    assert!(!argv.stdio);
    assert_eq!(early_cli_flags_of(&argv), None);
    assert_eq!(super::ordinary_cli_flags_of(&argv), Some(2));
    assert!(!render_help("<VERSION>").contains("mcp-stdio"));
}

/// SECREF-BOOT: `--validate` resolves the documented `{ file: .. }` and `{ env: .. }` secret
/// references (docs/operations.md) through the linked secret images, as boot does: a config that
/// boots validates. A reference that does not resolve, and one naming a secret module no image
/// admits, are still refused.
#[cfg(distribution_root)]
#[test]
fn secret_ref_validate_resolves_documented_env_and_file_references_as_boot_does() {
    use crate::root::test_plugins as plugins;
    crate::dist_root_install::install();
    busbar_kernel::preflight::install_operator(crate::root::auth_bindings::operator_binding());
    // The start stage's publish (`register_root`): the linked secret images' grammar.
    crate::root::native_secrets::linked_for_tests();
    let library_path = plugins::application_store_library();
    let module = plugins::native_image(&library_path).name;
    let manifest = plugins::native_manifest("store", &library_path, plugins::FIXTURE_PUBLISHER);
    let library = std::fs::read(&library_path).expect("the application Store image reads");
    let directory = plugins::scratch("validate-secret-ref");
    std::fs::write(
        directory.join("store.tar.gz"),
        plugins::signed(&crate::dist_root_install::release_key(), manifest, &library),
    )
    .expect("stage the signed application Store");
    let key = directory.join("signing.key");
    std::fs::write(&key, "5a".repeat(32)).expect("write the signing key file");
    let variable = "BUSBAR_SECREF_BOOT_VALIDATE_SIGNING_KEY";
    std::env::set_var(variable, "5a".repeat(32));
    let providers = directory.join("providers.yaml");
    std::fs::write(&providers, "{}\n").expect("write providers.yaml");
    let plain =
        busbar_contract::json::json!({ "accept": ["plaintext"], "reason": "validate fixture" });
    let validate = |signing_key: busbar_contract::json::Value| -> Result<(), String> {
        let config = directory.join("config.yaml");
        let document = busbar_contract::json::json!({
            "providers": {},
            "listen_insecure_transport": plain,
            "admin_listen_insecure_transport": plain,
            "auth": { "chain": [], "signing_key": signing_key },
            "store": { "module": module, "settings": plugins::application_store_settings(&directory) },
            "plugins": plugins::trusted_config_document(&directory),
        });
        std::fs::write(
            &config,
            busbar_contract::json::to_string(&document).expect("the document encodes"),
        )
        .expect("write config.yaml");
        // As `main`'s `--validate` runs it: one worker drives the opens and `check`'s secret reads.
        busbar_kernel::rt::multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("the validation runtime")
            .block_on(super::validate_judged(&config, Some(&providers), false))
            .map(drop)
            .map_err(|refused| refused.render())
    };

    let file = validate(busbar_contract::json::json!({ "file": key }));
    assert!(
        file.is_ok(),
        "a documented `{{file: ..}}` signing key that resolves validates: {file:?}"
    );
    let env = validate(busbar_contract::json::json!({ "env": variable }));
    assert!(
        env.is_ok(),
        "a documented `{{env: ..}}` signing key that resolves validates: {env:?}"
    );
    let absent = validate(busbar_contract::json::json!({ "file": directory.join("absent.key") }));
    assert!(
        absent
            .as_ref()
            .is_err_and(|refused| refused.contains("auth.signing_key")),
        "a `{{file: ..}}` that does not resolve is refused by its position: {absent:?}"
    );
    let unset = validate(busbar_contract::json::json!({ "env": "BUSBAR_SECREF_BOOT_NEVER_SET" }));
    assert!(
        unset
            .as_ref()
            .is_err_and(|refused| refused.contains("auth.signing_key")),
        "an `{{env: ..}}` naming an unset variable is refused by its position: {unset:?}"
    );
    let unadmitted = validate(busbar_contract::json::json!({
        "module": "secret-not-admitted", "settings": { "path": key },
    }));
    assert!(
        unadmitted.is_err(),
        "a reference to a secret module no image admits is refused"
    );
    std::env::remove_var(variable);
    std::fs::remove_dir_all(&directory).expect("remove the validate fixture");
}

/// THREAT_MODEL.md:288-291 ("plugin fetch ... never under `--validate`"): `--validate` of a
/// configuration with plugins enabled and a `plugins.fetch` entry whose file is not in
/// `plugins.dir` fetches nothing (cli.rs passes the check `fetch: None`): the configuration
/// validates, the far end the entry names is never dialled, and the file never lands in
/// `plugins.dir`.
#[cfg(distribution_root)]
#[test]
fn validate_never_runs_the_plugins_fetch() {
    use crate::root::test_plugins as plugins;
    crate::dist_root_install::install();
    busbar_kernel::preflight::install_operator(crate::root::auth_bindings::operator_binding());
    crate::root::native_secrets::linked_for_tests();
    let library_path = plugins::application_store_library();
    let module = plugins::native_image(&library_path).name;
    let manifest = plugins::native_manifest("store", &library_path, plugins::FIXTURE_PUBLISHER);
    let library = std::fs::read(&library_path).expect("the application Store image reads");
    let directory = plugins::scratch("validate-never-fetches");
    std::fs::write(
        directory.join("store.tar.gz"),
        plugins::signed(&crate::dist_root_install::release_key(), manifest, &library),
    )
    .expect("stage the signed application Store");
    let key = directory.join("signing.key");
    std::fs::write(&key, "5a".repeat(32)).expect("write the signing key file");
    let providers = directory.join("providers.yaml");
    std::fs::write(&providers, "{}\n").expect("write providers.yaml");
    // The far end the fetch entry names: a counting listener no dial may reach.
    let far_end = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback far end");
    far_end
        .set_nonblocking(true)
        .expect("the far end does not block");
    let port = far_end.local_addr().expect("its address").port();
    const UNFETCHED: &str = "never-fetched.tar.gz";
    let mut plugin_config = plugins::trusted_config(&directory);
    assert!(plugin_config.enabled, "plugins are enabled");
    plugin_config
        .fetch
        .push(busbar_kernel::config::PluginFetch::Url(
            busbar_kernel::config::UrlFetch {
                url: format!("https://127.0.0.1:{port}/{UNFETCHED}"),
                sha256: None,
            },
        ));
    let plugin_block = plugins::config_document(&plugin_config);
    let plain =
        busbar_contract::json::json!({ "accept": ["plaintext"], "reason": "validate fixture" });
    let config = directory.join("config.yaml");
    let document = busbar_contract::json::json!({
        "providers": {},
        "listen_insecure_transport": plain,
        "admin_listen_insecure_transport": plain,
        "auth": { "chain": [], "signing_key": { "file": key } },
        "store": { "module": module, "settings": plugins::application_store_settings(&directory) },
        "plugins": plugin_block,
    });
    std::fs::write(
        &config,
        busbar_contract::json::to_string(&document).expect("the document encodes"),
    )
    .expect("write config.yaml");
    // As `main`'s `--validate` runs it: one worker drives the opens and `check`'s secret reads.
    let validated = busbar_kernel::rt::multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("the validation runtime")
        .block_on(super::validate_judged(&config, Some(&providers), false))
        .map(drop)
        .map_err(|refused| refused.render());
    assert!(
        validated.is_ok(),
        "a configuration listing an unfetched plugins.fetch entry validates: {validated:?}"
    );
    assert!(
        far_end
            .accept()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::WouldBlock),
        "--validate never dialled the plugins.fetch far end"
    );
    assert!(
        !directory.join(UNFETCHED).exists(),
        "--validate wrote nothing into plugins.dir"
    );
    std::fs::remove_dir_all(&directory).expect("remove the validate fixture");
}

/// PLUGIN-FAULT-POLICY N3 point 3 (charter rule 8): `--validate` judges a `plugins.breakers.<instance>` name by
/// the walk's one enumerator of configured plugin instances, as boot and every apply do, so a block naming a
/// transport DROPPED INTO the plugin folder validates (a transport has no config section: its instance is its
/// admitted image), and a name no instance answers to is still refused under BUSBAR-3110.
#[cfg(distribution_root)]
#[test]
fn validate_accepts_a_breaker_block_naming_a_dropped_in_transport_and_refuses_an_unknown_name() {
    use crate::root::test_plugins as plugins;
    use busbar_contract::json;
    let library_path = plugins::application_store_library();
    let module = plugins::native_image(&library_path).name;
    let manifest = plugins::native_manifest("store", &library_path, plugins::FIXTURE_PUBLISHER);
    let library = std::fs::read(&library_path).expect("the application Store image reads");
    let directory = plugins::scratch("validate-breaker-dropped-transport");
    std::fs::write(
        directory.join("store.tar.gz"),
        plugins::signed(&crate::dist_root_install::release_key(), manifest, &library),
    )
    .expect("stage the signed application Store");
    let transport =
        plugins::stage_dropped_in(&directory, "transport", "BUSBAR_TEST_TRANSPORT_WS_CDYLIB");
    // `--validate`'s process starts over the configured folder (`main`'s start stage reads config.yaml's
    // `plugins:` block), so its start prepare admits the dropped-in transport and fixes the scheme table
    // every read of the same folder builds.
    plugins::start_with_plugins(plugins::trusted_config(&directory));
    crate::dist_root_install::install();
    busbar_kernel::preflight::install_operator(crate::root::auth_bindings::operator_binding());
    crate::root::native_secrets::linked_for_tests();
    let key = directory.join("signing.key");
    std::fs::write(&key, "5a".repeat(32)).expect("write the signing key file");
    let providers = directory.join("providers.yaml");
    std::fs::write(&providers, "{}\n").expect("write providers.yaml");
    let plain = json::json!({ "accept": ["plaintext"], "reason": "validate fixture" });
    let validate = |instance: &str| -> Result<(), String> {
        let config = directory.join("config.yaml");
        let mut plugin_block = plugins::trusted_config_document(&directory);
        plugin_block["breakers"] = json::json!({});
        plugin_block["breakers"][instance] = json::json!({ "base_cooldown_secs": 4 });
        let document = json::json!({
            "providers": {},
            "listen_insecure_transport": plain,
            "admin_listen_insecure_transport": plain,
            "auth": { "chain": [], "signing_key": { "file": key } },
            "store": { "module": module, "settings": plugins::application_store_settings(&directory) },
            "plugins": plugin_block,
        });
        std::fs::write(
            &config,
            json::to_string(&document).expect("the document encodes"),
        )
        .expect("write config.yaml");
        busbar_kernel::rt::multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("the validation runtime")
            .block_on(super::validate_judged(&config, Some(&providers), false))
            .map(drop)
            .map_err(|refused| refused.render())
    };

    let dropped_in = validate(&transport);
    assert!(
        dropped_in.is_ok(),
        "a block naming the dropped-in transport `{transport}` validates, as it boots: {dropped_in:?}"
    );
    let unknown = validate("nosuch");
    assert!(
        unknown
            .as_ref()
            .is_err_and(|refused| refused.contains("BUSBAR-3110")
                && refused.contains("plugins.breakers.nosuch")),
        "a block naming no configured plugin instance is refused under its code: {unknown:?}"
    );
    std::fs::remove_dir_all(&directory).expect("remove the validate fixture");
}

/// UD-63: a 1.5.5 launcher's `BUSBAR_PROVIDERS` names the catalog but is not the `--providers` flag
/// (1.5.5 had none); only the command line gives the flag.
#[test]
fn the_providers_env_is_not_the_providers_flag() {
    let env = |name: &str| {
        (name == "BUSBAR_PROVIDERS").then(|| std::ffi::OsString::from("/old/providers.yaml"))
    };
    let launcher = super::argv_with_env(Vec::<&str>::new(), env);
    assert_eq!(launcher.providers.as_deref(), Some("/old/providers.yaml"));
    assert!(!launcher.providers_flag_given());
    let flagged = super::argv_with_env(["--providers", "/new/providers.yaml"], env);
    assert_eq!(flagged.providers.as_deref(), Some("/new/providers.yaml"));
    assert!(flagged.providers_flag_given());
}
