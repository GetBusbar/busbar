// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! E03 (KA-F2, KR-I9, KR-I22; ARCH D7): core has no authorization-server root of its own. An
//! authorization server is an ordinary auth instance (`identity-providers.<name>: {module, settings}`)
//! whose settings are opaque to core; a 1.5.5 top-level `oauth_as:` reaches a running config only
//! through migrate, which moves it into such an instance. A hosted-login method's client credentials
//! are that instance's own settings, never core keys.

use crate::config::{augment_config_error, BrowserLoginCfg, DeployCfg, IdentityProviderCfg};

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

/// RED until `RootCfg`/`DeployCfg` hold no `oauth_as` (config/mod.rs, E07 after E03).
#[test]
fn a_top_level_oauth_as_root_is_not_a_core_key() {
    let yaml = "oauth_as:\n  issuer: https://as.example\n  signing_key: { env: AS_KEY }\n";
    let err = match busbar_contract::yaml::from_str::<DeployCfg>(yaml).map_err(augment_config_error)
    {
        Ok(_) => {
            panic!("a top-level `oauth_as:` must be refused: it is migrated into an auth instance")
        }
        Err(err) => err,
    };
    assert!(err.contains("oauth_as"), "{err}");
}

/// The shape migrate writes: the authorization server is an auth instance whose block rides in its
/// opaque `settings`, judged by the plugin, not by core.
#[test]
fn the_migrated_authorization_server_is_an_ordinary_auth_instance() {
    let def: IdentityProviderCfg = busbar_contract::yaml::from_str(
        "module: oauth-as\nsettings:\n  issuer: https://as.example\n  signing_key: { env: AS_KEY }\n",
    )
    .expect("an auth instance with opaque settings parses");
    assert_eq!(def.module, "oauth-as");
    assert!(
        !def.settings.is_empty(),
        "the whole block is carried as the instance's own settings"
    );
}

/// RED until `BrowserLoginCfg` loses `client_id`/`client_secret` (KR-I9): the plugin reads its own
/// client credentials from its settings; core keeps only the generic attempt-limit keys.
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

/// KR-I8: a mint ceiling bounds every plane-declared resource kind the same way a role binding
/// grants it (`allowed_<kind>s`), and a typo'd ceiling key is still refused at parse.
#[test]
fn a_mint_ceiling_reads_every_kind_through_one_grammar() {
    use crate::config::{MintCeilingCfg, RoleBindingCfg};
    let ceiling: MintCeilingCfg =
        busbar_contract::yaml::from_str("allowed_pools: [cheap]\nallowed_tools: [search]\n")
            .expect("a ceiling over two kinds parses");
    assert_eq!(ceiling.kind_grant("pool"), Some(&["cheap".to_string()][..]));
    assert_eq!(
        ceiling.kind_grant("tool"),
        Some(&["search".to_string()][..])
    );
    assert_eq!(
        ceiling.kind_grant("agent"),
        None,
        "an absent kind is unbounded"
    );
    refused::<MintCeilingCfg>("max_tll: 7d\n", "max_tll");

    let binding: RoleBindingCfg =
        busbar_contract::yaml::from_str("allowed_pools: []\nallowed_agents: [planner]\n")
            .expect("a binding over two kinds parses");
    assert_eq!(binding.kind_grant("pool"), Some(&[][..]));
    assert_eq!(
        binding.kind_grant("agent"),
        Some(&["planner".to_string()][..])
    );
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
