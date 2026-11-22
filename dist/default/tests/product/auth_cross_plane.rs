// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonValueTrait as _;
use busbar_kernel::auth::UpstreamCreds;
use std::sync::Arc;

use crate::root::test_plugins as plugins;

#[tokio::test]
async fn test_open_door_regardless_of_upstream_creds() {
    crate::dist_root_install::install();
    for (upstream_creds, word) in [
        (UpstreamCreds::Own, "own"),
        (UpstreamCreds::Passthrough, "passthrough"),
    ] {
        crate::dist_root_install::install();
        let library_path = crate::root::test_plugins::application_store_library();
        let module = crate::root::test_plugins::native_image(&library_path).name;
        let manifest = crate::root::test_plugins::native_manifest(
            "store",
            &library_path,
            plugins::FIXTURE_PUBLISHER,
        );
        let library = std::fs::read(library_path).expect("the actual store library reads");
        let directory = plugins::scratch(&format!(
            "open-door-auth-{}",
            busbar_kernel::door::op_id().counter()
        ));
        let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
        std::fs::write(directory.join("store.tar.gz"), archive)
            .expect("stage the actual store archive");
        let settings = crate::root::test_plugins::application_store_settings(&directory);
        assert!(
            settings.is_object(),
            "the actual store settings are an object"
        );
        // ROOT-TERM-CUT: the all-pools credential default is a word of the llm plane's block, carried
        // by each member its catalog serves, so the block states it beside one direct model.
        let fixture = crate::distribution::config_validation_application::proto_a();
        let api_key = directory.join("provider-api-key");
        std::fs::write(&api_key, "test-provider-key").expect("write the test provider key");
        let defs = std::collections::HashMap::from([(
            "p".to_string(),
            busbar_contract::yaml::from_str::<busbar_kernel::config::ProviderDef>(&format!(
                "protocol: {fixture}\nbase_url: \"https://api.example.com\"\nerror_map:\n  \"400\": client_error\n"
            ))
            .expect("the fixture provider definition parses"),
        )]);
        let plugin_config = plugins::trusted_config(&directory);
        let deploy = crate::distribution::config_validation_application::boot_read_under(
            serde_json::json!({
                "providers": { "p": { "api_key": { "file": api_key } } },
                "auth": { "chain": [] },
                "store": { "module": module, "settings": settings },
                "advanced": {  },
                "pools": {
                    "upstream_credentials": word,
                    "models": {
                        "p-model": crate::distribution::config_validation_application::make_model(
                            "p", 10,
                        ),
                    },
                },
            }),
            &plugin_config,
        )
        .expect("the product deployment parses");
        let config = busbar_kernel::config::resolve_with_provider_planes(
            &deploy,
            &defs,
            &crate::distribution::config_validation_application::linked_provider_planes(),
        )
        .expect("the product deployment resolves")
        .config;
        let rules = Arc::new(crate::root::door_steps::Rules::default())
            as Arc<dyn busbar_kernel::appbuild::RootRules>;
        let (app, rotate, limits) = crate::root::real_store::build_app(
            crate::root::test_plugins::plaintext_listeners(config),
            plugin_config,
            None,
            Default::default(),
            Default::default(),
            (None, None),
            None,
            &rules,
        )
        .await
        .expect("the actual product builds the door deployment");

        assert!(app.auth.is_open(), "an empty chain is the open relay");
        assert_eq!(app.upstream_creds(), upstream_creds);
        drop(limits);
        drop(rotate);
    }
}
