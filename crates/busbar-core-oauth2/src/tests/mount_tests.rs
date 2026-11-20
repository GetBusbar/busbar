// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json;

#[test]
fn an_absent_block_is_every_default() {
    let deploy: busbar_kernel::config::DeployCfg =
        json::from_value(&json::json!({"providers": {}, "models": {}}))
            .expect("a minimal deploy config parses");
    busbar_kernel::config::resolve(&deploy, &std::collections::HashMap::new())
        .expect("a minimal config resolves");
    assert_eq!(
        crate::config::settings_of(None),
        Ok(crate::config::OauthAsCfg::default()),
        "no `oauth_as:` is the issuer with every default, never an identity: that is \
         public_url's alone"
    );
    assert_eq!(
        crate::config::seam_check(
            &busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>("{}")
                .expect("an empty mapping parses")
        ),
        Ok(Vec::new()),
        "an empty block names no secret"
    );
}

#[tokio::test]
async fn the_owner_seam_keeps_the_complete_configured_identity() {
    let config = crate::config::OauthAsCfg {
        default_grant: vec!["read".into()],
        fapi2: true,
        ..Default::default()
    };
    let expected = crate::testkit::identity(&config);
    let handle = crate::testkit::generation(crate::testkit::awake(
        Some(&config),
        vec![crate::testkit::RESOURCE.to_string()],
        None,
        crate::testkit::memory_store().await,
    ))
    .await;
    assert_eq!(crate::testkit::serving_of(&handle).identity(), &expected);
}
