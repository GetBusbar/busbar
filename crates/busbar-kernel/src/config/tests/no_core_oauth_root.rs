// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! E03 (KR-I9, KR-B9): a hosted-login method's client credentials are its auth instance's own
//! settings, never core keys (RED until BrowserLoginCfg loses client_id/client_secret); the `keys`
//! reader's carriers are the `keys` entry's own settings. DESIGN-REFINE R22 (supersedes OAUTH-CORE
//! S11): the top-level `oauth_as:` block stays (optional, opaque to the kernel, as docs and site
//! say); `auth.issuance` is no key.

use crate::config::{augment_config_error, BrowserLoginCfg, DeployCfg};

fn refused<T: serde::de::DeserializeOwned + std::fmt::Debug>(yaml: &str, key: &str) {
    let err = match busbar_contract::yaml::from_str::<T>(yaml).map_err(augment_config_error) {
        Ok(parsed) => panic!("`{key}` must not be a core key, but it parsed: {parsed:?}"),
        Err(err) => err,
    };
    assert!(
        err.contains(key),
        "the refusal must name `{key}`, so the operator knows which key to migrate: {err}"
    );
}

/// RED until `BrowserLoginCfg` loses `client_id`/`client_secret` (KR-I9): the plugin reads its own
/// client credentials from its settings; core keeps only the generic attempt-limit keys.
/// R22 (DESIGN-REFINE; docs/configuration.md "Plane sections and `oauth_as`"): a 1.5.5/1.6-dev
/// top-level `oauth_as:` block loads unchanged, opaque to the kernel; the issuer settings never move
/// to `auth.issuance`, which is refused as an unknown key, naming it.
#[test]
fn a_top_level_oauth_as_block_loads_and_auth_issuance_is_no_key() {
    let deploy =
        busbar_contract::yaml::from_str::<DeployCfg>("oauth_as:\n  issuer: https://as.example\n")
            .map_err(augment_config_error)
            .expect("the documented top-level `oauth_as:` block loads (R22)");
    assert!(deploy.oauth_as.is_some(), "the block is kept for its owner");
    let err = match busbar_contract::yaml::from_str::<DeployCfg>("auth:\n  issuance: {}\n")
        .map_err(augment_config_error)
    {
        Ok(_) => panic!("`auth.issuance` must be refused, naming the key"),
        Err(err) => err,
    };
    assert!(err.contains("issuance"), "{err}");
}

#[test]
fn browser_login_holds_no_client_credentials() {
    refused::<BrowserLoginCfg>("client_id: busbar\n", "client_id");
    refused::<BrowserLoginCfg>("client_secret: { env: CLIENT_SECRET }\n", "client_secret");
    let kept: BrowserLoginCfg =
        busbar_contract::yaml::from_str("max_failures: 5\nfailure_window: 15m\n")
            .expect("the generic attempt-limit keys stay core's");
    assert_eq!(kept.max_failures, Some(5));
    assert_eq!(kept.failure_window.as_deref(), Some("15m"));
}

/// KR-B9 (E02's NEEDS to E03): the `keys` reader's carriers are the `keys` entry's own settings,
/// never a list core keeps; absent = `authorization: Bearer`; a malformed list refuses.
#[test]
fn key_carriers_come_from_the_keys_entry_settings() {
    use crate::config::{AuthCfg, AuthChainEntry, KEYS_MODULE};
    use crate::issued::KeyCarriers;
    let entry = |settings: &str| AuthChainEntry {
        settings: busbar_contract::yaml::from_str(settings).expect("settings parse"),
        ..AuthChainEntry::bare(KEYS_MODULE)
    };
    assert_eq!(
        AuthCfg::with_chain(vec![AuthChainEntry::bare(KEYS_MODULE)]).key_carriers(),
        Ok(KeyCarriers::default())
    );
    assert_eq!(
        AuthCfg::with_chain(vec![entry("carriers: [authorization, x-api-key]\n")]).key_carriers(),
        KeyCarriers::configured(&["authorization", "x-api-key"])
    );
    for bad in [
        "carriers: []\n",
        "carriers: [X-Api-Key]\n",
        "carriers: x-api-key\n",
    ] {
        let err = AuthCfg::with_chain(vec![entry(bad)])
            .key_carriers()
            .expect_err("a malformed carrier list is refused");
        assert!(err.contains("settings.carriers"), "{bad}: {err}");
    }
}
