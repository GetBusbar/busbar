// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json;

#[test]
fn an_absent_block_is_every_default() {
    let deploy: busbar_kernel::config::DeployCfg =
        json::from_value(&json::json!({"providers": {}})).expect("a minimal deploy config parses");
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

/// The owner's list of its public paths is exactly what its mount mounts, so core can bind no
/// mounted issuer path other than these as no route, and none of these is missed.
#[test]
fn the_no_route_paths_are_exactly_the_mounted_public_paths() {
    crate::testkit::install_test_seam();
    let mut listed: Vec<String> = crate::mount::PUBLIC_PATHS
        .iter()
        .map(|path| (*path).to_owned())
        .collect();
    listed.sort();
    assert_eq!(busbar_kernel::issuer::seam::public_paths(), listed);
}

/// A dormant issuer's every public path is no route (core binds it as an unknown path, so the
/// paths are not told apart from one); a serving issuer's paths are its own, the pushed
/// authorization request endpoint excepted while the FAPI 2.0 posture is off; a path that is not
/// the issuer's is never claimed.
#[tokio::test]
async fn a_dormant_issuers_paths_are_no_route_and_a_serving_ones_are_its_own() {
    use crate::mount::{seam_no_route, PUBLIC_PATHS};
    let mut dormant = crate::testkit::awake(
        None,
        vec![crate::testkit::RESOURCE.to_string()],
        None,
        crate::testkit::memory_store().await,
    );
    dormant.public_url = None;
    let dormant = crate::testkit::generation(dormant).await;
    let serving = crate::testkit::generation(crate::testkit::awake(
        None,
        vec![crate::testkit::RESOURCE.to_string()],
        None,
        crate::testkit::memory_store().await,
    ))
    .await;
    let fapi2 = crate::config::OauthAsCfg {
        default_grant: vec!["read".into()],
        fapi2: true,
        ..Default::default()
    };
    let fapi2 = crate::testkit::generation(crate::testkit::awake(
        Some(&fapi2),
        vec![crate::testkit::RESOURCE.to_string()],
        None,
        crate::testkit::memory_store().await,
    ))
    .await;
    for path in PUBLIC_PATHS {
        assert!(seam_no_route(None, path), "{path} with no handle");
        assert!(seam_no_route(Some(&dormant), path), "{path} while dormant");
        assert_eq!(
            seam_no_route(Some(&serving), path),
            path == crate::config::PAR_PATH,
            "{path} while serving without FAPI 2.0"
        );
        assert!(
            !seam_no_route(Some(&fapi2), path),
            "{path} while serving under FAPI 2.0"
        );
    }
    for path in [
        "/v1/chat/completions",
        "/no-such-issuer-path",
        "/token/x",
        "",
    ] {
        assert!(!seam_no_route(None, path), "{path} is not the issuer's");
        assert!(
            !seam_no_route(Some(&serving), path),
            "{path} is not the issuer's"
        );
    }
}
