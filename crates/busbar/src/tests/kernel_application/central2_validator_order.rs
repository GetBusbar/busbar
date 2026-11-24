// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use crate::root::test_plugins as plugins;
use busbar_contract::json::JsonValueTrait as _;
#[test]
fn secrets_block_rejects_builtin_resolver_names() {
    const CHILD: &str = "BUSBAR_CENTRAL2_VALIDATOR_CHILD";
    const WITNESS: &str = "actual root validator phase assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");

    for reserved in ["env", "file"] {
        crate::dist_root_install::install();
        // Bind the linked operator: the config takes the closed default admin chain.
        busbar_kernel::preflight::install_operator(crate::root::auth_bindings::operator_binding());
        let library_path = crate::root::test_plugins::application_store_library();
        let module = crate::root::test_plugins::native_image(&library_path).name;
        let manifest = crate::root::test_plugins::native_manifest(
            "store",
            &library_path,
            crate::root::test_plugins::FIXTURE_PUBLISHER,
        );
        let library = std::fs::read(library_path).expect("the actual store library reads");
        let directory = plugins::scratch("central2-validator-order");
        let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
        std::fs::write(directory.join("store.tar.gz"), archive)
            .expect("stage the actual store archive");
        let settings = crate::root::test_plugins::application_store_settings(&directory);
        assert!(
            settings.is_object(),
            "the actual store settings are an object"
        );
        let dialect = crate::dist_root_install::llm_dialects()
            .into_iter()
            .next()
            .expect("the actual distribution declares a provider dialect");
        let provider_defs = serde_json::from_value(serde_json::json!({
            "acme": {"protocol": dialect, "base_url": "https://api.example.com"}
        }))
        .expect("the actual provider catalog entry parses");
        let deploy = busbar_kernel::config::deploy_from_deserializer(serde_json::json!({
        "providers": {"acme": {"protocol": dialect, "base_url": "https://api.example.com", "api_key": "none"}},
        "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    }), &crate::root::boot::axis_test_grammar())
    .expect("the product deployment parses");
        let mut cfg = busbar_kernel::config::resolve(&deploy, &provider_defs)
            .expect("the product deployment resolves");
        cfg.providers.get_mut("acme").unwrap().api_key =
            crate::distribution::config_validation_application::source_fill("K");
        let plugins_cfg = crate::root::test_plugins::trusted_config(&directory);
        cfg.secrets.insert(
            reserved.to_string(),
            busbar_kernel::config::SecretModuleCfg::default(),
        );
        let errs = busbar_kernel::config_validate::validate(&cfg).unwrap_err();
        let refusal = errs
            .iter()
            .find(|e| e.starts_with(&format!("BUSBAR-3121: secrets.{reserved}: ")))
            .unwrap_or_else(|| panic!("reserved '{reserved}' not refused: {errs:?}"));
        assert!(
            refusal.starts_with(&format!(
                "BUSBAR-3121: secrets.{reserved}: the '{reserved}' secret module takes no \
                 module-level config; its settings ("
            )) && refusal.contains(
                ") belong on each individual secret reference, not in the top-level `secrets:` \
                 block"
            ),
            "reserved '{reserved}' refused in the semantic pass's words: {refusal}"
        );

        let refused = busbar_kernel::config_validate::check(
            &cfg,
            busbar_kernel::config_validate::Check {
                plugins: &plugins_cfg,
                unset_env_vars: &[],
                root: &busbar_kernel::config_validate::no_root_rules,
                fetch: None,
                resolve_builtins: false,
                secret_axis: busbar_kernel::config::secret::live_axis(),
            },
        )
        .unwrap_err();
        assert!(
            matches!(&refused, busbar_kernel::config_validate::Refusal::Config(e) if e.contains(refusal)),
            "the one validator refuses '{reserved}' in the semantic pass: {refused:?}"
        );
    }
    println!("{WITNESS}");
}
#[test]
fn one_validator_refuses_in_one_order() {
    const CHILD: &str = "BUSBAR_CENTRAL2_VALIDATOR_CHILD";
    const WITNESS: &str = "actual root validator phase assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    crate::dist_root_install::install();
    // Bind the linked operator: the config takes the closed default admin chain.
    busbar_kernel::preflight::install_operator(crate::root::auth_bindings::operator_binding());
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("central2-validator-order");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let dialect = crate::dist_root_install::llm_dialects()
        .into_iter()
        .next()
        .expect("the actual distribution declares a provider dialect");
    let provider_defs = serde_json::from_value(serde_json::json!({
        "acme": {"protocol": dialect, "base_url": "https://api.example.com"}
    }))
    .expect("the actual provider catalog entry parses");
    let deploy = busbar_kernel::config::deploy_from_deserializer(serde_json::json!({
        "providers": {"acme": {"protocol": dialect, "base_url": "https://api.example.com", "api_key": "none"}},
        "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    }), &crate::root::boot::axis_test_grammar())
    .expect("the product deployment parses");
    let mut cfg = busbar_kernel::config::resolve(&deploy, &provider_defs)
        .expect("the product deployment resolves");
    let plugins = crate::root::test_plugins::trusted_config(&directory);
    let check = |cfg: &busbar_kernel::config::RootCfg,
                 root: &dyn Fn(&busbar_kernel::config::RootCfg) -> Result<(), String>,
                 resolve_builtins: bool| {
        busbar_kernel::config_validate::check(
            cfg,
            busbar_kernel::config_validate::Check {
                plugins: &plugins,
                unset_env_vars: &[],
                root,
                fetch: None,
                resolve_builtins,
                secret_axis: busbar_kernel::config::secret::live_axis(),
            },
        )
    };
    let refuse_root = |_: &busbar_kernel::config::RootCfg| Err("the root refuses".to_string());

    cfg.providers.get_mut("acme").unwrap().api_key =
        busbar_kernel::config::SecretRef::Source(busbar_contract::secret_ref::SourceReference {
            module: "typo-ref".to_string(),
            settings: Default::default(),
        });
    // A canonical 1.6 secret instance states its module (483fa289df: the registry judges the
    // instance's bound image, not its name); this one names a module nothing provides.
    cfg.secrets.insert(
        "typo-vault".to_string(),
        busbar_kernel::config::SecretModuleCfg {
            module: "typo-vault".to_string(),
            ..Default::default()
        },
    );
    match check(&cfg, &busbar_kernel::config_validate::no_root_rules, false) {
        Err(busbar_kernel::config_validate::Refusal::Plugins(e)) => assert!(
            e.starts_with("secrets.typo-vault: no loadable `kind: secret` plugin"),
            "the `secrets:` block is judged before the references: {e}"
        ),
        other => panic!("refused by the registry half: {other:?}"),
    }

    assert_eq!(
        check(&cfg, &refuse_root, false).unwrap_err(),
        busbar_kernel::config_validate::Refusal::Root("the root refuses".to_string())
    );

    cfg.secrets.clear();
    match check(&cfg, &busbar_kernel::config_validate::no_root_rules, false) {
        Err(busbar_kernel::config_validate::Refusal::Plugins(e)) => assert!(
            e.contains(
                "references secret module 'typo-ref', but no admitted `kind: secret` module is \
                 named or aliased 'typo-ref'"
            ),
            "the reference is refused: {e}"
        ),
        other => panic!("refused by the registry half: {other:?}"),
    }

    cfg.limits.upstream_error_body_max_bytes = 0;
    assert!(
        matches!(
            check(&cfg, &refuse_root, false),
            Err(busbar_kernel::config_validate::Refusal::Config(_))
        ),
        "the semantic pass answers first"
    );

    let var = "BUSBAR_S10_ONE_VALIDATOR_UNSET_VAR";
    assert!(std::env::var_os(var).is_none());
    let mut cfg = busbar_kernel::config::resolve(&deploy, &provider_defs)
        .expect("fresh ordinary config resolves");
    cfg.providers.get_mut("acme").unwrap().api_key =
        crate::distribution::config_validation_application::source_fill(var);
    assert!(check(&cfg, &busbar_kernel::config_validate::no_root_rules, false).is_ok());
    // `--validate` opens the linked secret instances before it resolves the built-in references
    // (`cli::validate_judged`); the axis resolves through them while this lives.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("the resolution runtime builds");
    let process = crate::root::boot::images::process().expect("the process plugin resources");
    let images = crate::root::boot::images::prepare(
        &process,
        &busbar_kernel::config::grammar::PhaseOneIn::of(&plugins),
    )
    .map_err(|refusal| refusal.0)
    .expect("the configured images prepare as `--validate` prepares them");
    let guard = crate::root::connector::dest_judge(&cfg).guard().clone();
    let _opened = runtime
        .block_on(crate::root::min3_boot::ValidateOpened::open(
            &process,
            images.images,
            &cfg,
            guard,
        ))
        .expect("the linked secret instances open offline");
    match check(&cfg, &busbar_kernel::config_validate::no_root_rules, true) {
        Err(busbar_kernel::config_validate::Refusal::Unresolved(e)) => {
            assert!(e.contains(var), "the unresolved reference is named: {e}")
        }
        other => panic!("refused as unresolved: {other:?}"),
    }
    println!("{WITNESS}");
}
