// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
#[test]
fn captured_interpolation_reuses_the_current_injection_checks() {
    let mut unset = Vec::new();
    let text = super::super::interpolate_env_lookup(
        "port: ${PORT}",
        super::super::EnvSubst::Strict,
        &mut unset,
        |key| (key == "PORT").then(|| "42".into()),
    )
    .unwrap();
    assert_eq!(text, "port: 42");
    assert!(super::super::interpolate_env_lookup(
        "port: ${PORT}",
        super::super::EnvSubst::Strict,
        &mut unset,
        |_| Some("1\nother: injected".into())
    )
    .is_err());
}
#[test]
fn store_bootstrap_does_not_refuse_overlay_owned_identity_definitions() {
    let deploy: DeployCfg = busbar_contract::yaml::from_str(
        "auth: { chain: [overlay-corp], admin_auth: [overlay-admin] }\nstore: { module: memory }\n",
    )
    .unwrap();
    assert!(super::super::resolve(&deploy, &Default::default()).is_err());
    let bootstrap = resolve_store_bootstrap(&deploy).unwrap();
    assert_eq!(bootstrap.store.as_ref().unwrap().module, "memory");
    assert!(bootstrap.auth.unwrap().chain.is_empty());
    // The projection never changes the actual source or its final resolution obligations.
    assert!(super::super::resolve(&deploy, &Default::default()).is_err());
}
#[test]
fn complete_resolution_sees_recovered_named_definitions_and_hook_controls() {
    // The overlay's named definitions are read under the deployment read's grammar, so the
    // document is read through the grammar-carrying reader (an ambient decode is Unbound).
    let mut deploy = crate::config::deploy_from_yaml_str(
        "auth: { chain: [overlay-corp], admin_auth: [overlay-admin] }\nstore: { module: memory }\n",
        &crate::config::Grammar::empty(),
    )
    .unwrap();
    let doc: super::super::overlay::OverlayDoc = serde_json::from_value(serde_json::json!({
        "version":2,
        "hooks":{"guard":{"kind":"tap","module":"observer","phase":["response"],"groups":["restricted"]}},
        "groups":{"restricted":{"enabled":false}},
        "named_maps":{"identity-providers":{
            "overlay-corp":{"module":"approved-corp"},
            "overlay-admin":{"module":"approved-admin"}
        }}
    })).unwrap();
    super::super::overlay::apply_root_to_deploy(&mut deploy, &doc).expect("the overlay applies");
    let mut cfg = super::super::resolve(&deploy, &Default::default()).unwrap();
    super::super::overlay::merge_into(&mut cfg, doc);
    assert_eq!(cfg.auth.as_ref().unwrap().chain[0].module, "approved-corp");
    assert_eq!(
        cfg.auth.as_ref().unwrap().admin_auth[0].module,
        "approved-admin"
    );
    assert_eq!(cfg.hooks["guard"].groups, ["restricted"]);
    assert_eq!(
        cfg.hooks["guard"].resolved_stages(),
        [super::super::HookStage::Response]
    );
    assert!(!cfg.groups["restricted"].enabled);
}
#[test]
fn store_bootstrap_checks_security_before_opening_without_requiring_overlay_tls() {
    let deploy: DeployCfg =
        busbar_contract::yaml::from_str("store: { module: memory }\nadmin_require_mtls: true\n")
            .unwrap();
    let cfg = resolve_store_bootstrap(&deploy).unwrap();
    assert!(crate::config_validate::validate_bootstrap_security(&cfg).is_ok());
    for field in ["blocked_metadata_hosts", "allow_metadata_hosts"] {
        for invalid in ["169.254.0.0/16", "not-an-ip.123"] {
            let raw =
                format!("store: {{ module: memory }}\nsecurity: {{ {field}: ['{invalid}'] }}\n");
            let deploy: DeployCfg = busbar_contract::yaml::from_str(&raw).unwrap();
            let errors = resolve_store_bootstrap(&deploy).unwrap_err();
            assert!(
                errors.iter().any(|error| error.contains(field)),
                "{errors:?}"
            );
        }
    }
}
/// The crypto backend judges its own root section when the Store bootstrap resolves, exactly as on
/// the complete load: the projection carries the section as written. The linked software backend
/// owns no section and refuses any block, so its refusal shows the block reached it.
#[test]
fn store_bootstrap_hands_the_backend_section_to_the_linked_backend() {
    let mut deploy: DeployCfg =
        busbar_contract::yaml::from_str("store: { module: memory }\n").unwrap();
    assert!(resolve_store_bootstrap(&deploy).is_ok());
    deploy.backend_section = Some(busbar_contract::yaml::from_str("file: /x").unwrap());
    let errors = resolve_store_bootstrap(&deploy)
        .expect_err("the backend's refusal refuses the Store bootstrap");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("the software backend owns no config section")),
        "{errors:?}"
    );
}
/// The Store bootstrap dials out under the operator's `outbound` section: its trust store, proxy
/// resolution, private-address guard and upstream HTTP versions are the ones the operator wrote.
#[test]
fn store_bootstrap_dials_out_under_the_outbound_section() {
    let deploy: DeployCfg = busbar_contract::yaml::from_str(
        "store: { module: memory }\noutbound:\n  block_private_addresses: false\n  \
         proxy_resolution: proxy\n  http1_only: true\n  tls:\n    roots: system\n",
    )
    .unwrap();
    let cfg = resolve_store_bootstrap(&deploy).unwrap();
    assert!(!cfg.guard.block_private_addresses);
    assert_eq!(cfg.outbound_tls.roots, super::super::tls::TlsRoots::System);
    assert_eq!(
        cfg.proxy_resolution,
        super::super::tls::ProxyResolution::Proxy
    );
    assert!(cfg.limits.upstream_http1_only);
}
