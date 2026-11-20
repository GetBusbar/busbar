// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! E03 (KR-I9, KR-B9): a hosted-login method's client credentials are its auth instance's own
//! settings, never core keys (RED until BrowserLoginCfg loses client_id/client_secret); the `keys`
//! reader's carriers are the `keys` entry's own settings.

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
/// S11 (OAUTH-CORE.md; owned by OAC-4 once E03 releases this file): a legacy top-level `oauth_as:`
/// is refused at load, naming the key; it is never ignored. RED until DeployCfg holds no `oauth_as`.
#[test]
fn a_top_level_oauth_as_root_is_not_a_core_key() {
    let yaml = "oauth_as:\n  issuer: https://as.example\n";
    let err = match busbar_contract::yaml::from_str::<DeployCfg>(yaml).map_err(augment_config_error)
    {
        Ok(_) => panic!("a top-level `oauth_as:` must be refused, naming the key"),
        Err(err) => err,
    };
    assert!(err.contains("oauth_as"), "{err}");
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
