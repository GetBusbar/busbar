// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::HashMap;

use super::tests::base_deploy;
use super::*;

#[test]
fn the_destination_keys_parse_under_outbound() {
    let a: OutboundCfg = busbar_contract::yaml::from_str("block_private_addresses: false\n")
        .expect("the destination keys are outbound keys");
    assert!(!a.block_private_addresses);
}

#[test]
fn private_addresses_are_blocked_by_default() {
    assert!(OutboundCfg::default().block_private_addresses);
    let omitted: OutboundCfg = busbar_contract::yaml::from_str("{}\n").expect("parses");
    assert!(omitted.block_private_addresses);
    let cfg = resolve(&base_deploy(), &HashMap::new()).expect("resolve");
    let d = cfg.destinations();
    assert!(d.block_private_addresses);
    assert!(d.blocked.is_empty());
}

/// The one 1.5.5 security key that still feeds the guard is `blocked_metadata_hosts`; the retired
/// carve-outs never reach it (they are refused at validation, BUSBAR-3136).
#[test]
fn the_1_5_5_security_keys_feed_the_one_guard() {
    let mut deploy = base_deploy();
    deploy.security = Some(SecurityCfg {
        blocked_metadata_hosts: vec!["imds.corp.example".into()],
        allow_metadata_hosts: Vec::new(),
        allow_all_metadata: false,
    });
    let cfg = resolve(&deploy, &HashMap::new()).expect("resolve");
    assert_eq!(
        cfg.destinations(),
        Destinations {
            block_private_addresses: true,
            blocked: vec!["imds.corp.example".into()],
            listens: vec![
                crate::config::DEFAULT_LISTEN_ADDR.into(),
                crate::config::DEFAULT_ADMIN_LISTEN_ADDR.into(),
            ],
        }
    );
}

/// UPSTREAMS-DECLARED r3 section 2.4 removes the global destination grant. A configuration that
/// still carries the key is converted, not refused: it loads, the key grants nothing, and it is
/// not written back.
#[test]
fn a_configuration_still_carrying_allow_destinations_loads_and_grants_nothing() {
    for yaml in [
        "allow_destinations: [127.0.0.1]\n",
        "allow_destinations: []\n",
    ] {
        let advanced: AdvancedCfg = busbar_contract::yaml::from_str(yaml)
            .unwrap_or_else(|e| panic!("{yaml}: an old configuration must load: {e}"));
        assert!(advanced.block_private_addresses.is_none(), "{yaml}");
        assert_eq!(
            advanced.removed().collect::<Vec<_>>(),
            ["allow_destinations"]
        );
        let written = busbar_contract::yaml::to_string(&advanced).expect("serializes");
        assert!(!written.contains("allow_destinations"), "{written}");
    }
}

#[test]
fn allow_destinations_is_refused_by_the_settings_patch() {
    let err = busbar_contract::yaml::from_str::<crate::config::patch::AdvancedPatch>(
        "allow_destinations: [127.0.0.1]\n",
    )
    .expect_err("the settings door refuses the deleted advanced key")
    .to_string();
    assert!(err.contains("unknown field"), "{err}");
}

/// R4 and the owner ruling (the guard and its allowlist on every outbound path): `block_private_addresses:
/// false` is the documented global opt-out, so it always prints ONE advisory line at startup and on every
/// apply, naming every egress class; with the plugin subsystem on (a dropped-in plugin can be configured) the
/// same line says so. The default prints none.
#[test]
fn private_reach_opened_globally_always_warns_once() {
    let said = |block: bool, plugins: bool| {
        let mut deploy = base_deploy();
        deploy.outbound.block_private_addresses = block;
        deploy.plugins.enabled = plugins;
        resolve_saying(&deploy, &HashMap::new()).1
    };
    let lines = said(false, true);
    let hits: Vec<_> = lines
        .iter()
        .filter(|l| l.contains("block_private_addresses"))
        .collect();
    assert_eq!(hits.len(), 1, "{lines:?}");
    assert!(hits[0].contains("plugins are enabled"), "{lines:?}");
    for plugins in [false, true] {
        let lines = said(false, plugins);
        let hits: Vec<_> = lines
            .iter()
            .filter(|l| l.contains("block_private_addresses is false"))
            .collect();
        assert_eq!(hits.len(), 1, "plugins={plugins}: {lines:?}");
        assert!(hits[0].contains("every egress class"), "{lines:?}");
    }
    for (block, plugins) in [(true, true), (true, false)] {
        let lines = said(block, plugins);
        assert!(
            !lines.iter().any(|l| l.contains("block_private_addresses")),
            "block={block} plugins={plugins}: {lines:?}"
        );
    }
}
