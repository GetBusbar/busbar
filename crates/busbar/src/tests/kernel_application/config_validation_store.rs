// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::yaml;
use busbar_kernel::config;
use busbar_kernel::config_validate::validate;

/// UD-09 (owner; RULES D12, G): config is literal. A config with no `store:` block has no store and is
/// not refused for its absence; only a feature that keeps records needs one
/// (`config_validate::storeless_refusals`).
#[test]
fn a_config_without_a_store_block_is_not_refused_for_its_absence() {
    crate::dist_root_install::install();
    // Bind the linked operator: the config takes the closed default admin chain.
    busbar_kernel::preflight::install_operator(crate::root::auth_bindings::operator_binding());

    let deploy: config::DeployCfg =
        yaml::from_str("providers: {}\nlisten_insecure_transport: {accept: [plaintext], reason: \"test fixture listener\"}\nstore: {module: inert-store-metadata}\nauth: {chain: []}\n")
            .expect("host-only fixture parses");
    let mut cfg = config::resolve(&deploy, &std::collections::HashMap::new())
        .expect("host-only fixture resolves");
    assert!(
        validate(&cfg).is_ok(),
        "the fixture validates with its store: {:?}",
        validate(&cfg)
    );
    cfg.store = None;
    assert!(
        validate(&cfg).is_ok(),
        "the same config with no store: block validates: no store named is no store"
    );
    assert!(
        busbar_kernel::config_validate::storeless_refusals(&cfg).is_empty(),
        "nothing in it keeps records"
    );
}
