// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn p0_7_config_identity_ignores_node_block_and_rolling_boot_keeps_foreign_digest() {
    let cfg_a = "config_version: 1\nnode:\n  id: node-a\ngroups: {}\n";
    let cfg_b = "config_version: 1\nnode:\n  id: node-b\ngroups: {}\n";
    let cfg_none = "config_version: 1\ngroups: {}\n";
    assert_eq!(
        config_identity(cfg_a, "", "{}"),
        config_identity(cfg_b, "", "{}"),
        "distinct node.id values must not change config_identity"
    );
    assert_eq!(
        config_identity(cfg_a, "", "{}"),
        config_identity(cfg_none, "", "{}"),
        "omitting node block must match config_identity with node.id"
    );

    let (store, _held) = crate::issuer::shared_tests::fixture::store("p0-7-rolling-boot");
    let cfg_v1 = "config_version: 1\nlog: info\ngroups: {}\n";
    let cfg_v2 = "config_version: 1\nlog: debug\ngroups: {}\n";
    let (_g1, reg1) = Groups::try_from_config_boot(
        cfg_v1,
        cfg_v1,
        "",
        "{}",
        Some((None, None)),
        None,
        true,
        Some(Arc::clone(&store)),
        false,
        &[],
    )
    .expect("node 1 boots");
    let dig_v1 = config_identity(cfg_v1, "", "{}");
    assert!(reg1.0.is_some(), "node 1 holds a live boot claim");

    // Node 2 boots with updated config while node 1's boot claim is live.
    let gen_after_1 = host_get_sync(&store, GEN_INSTANCE, GEN_SCHEMA, GEN_KEY).expect("read gen");
    let (_g2, reg2) = Groups::try_from_config_boot(
        cfg_v2,
        cfg_v2,
        "",
        "{}",
        Some((None, gen_after_1.as_deref())),
        None,
        false,
        Some(Arc::clone(&store)),
        false,
        &[],
    )
    .expect("node 2 must boot during rolling update without crash-looping");
    let stored_dig = host_get_sync(&store, OVERLAY_INSTANCE, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY)
        .expect("read digest");
    assert_eq!(
        stored_dig.as_deref(),
        Some(dig_v1.as_bytes()),
        "rolling boot must preserve the authoritative Store digest while peers are live"
    );
    assert_eq!(
        reg2.1.as_ref().map(|sb| sb.1.as_slice()),
        Some(dig_v1.as_bytes()),
        "returned BootRegistration must carry the preserved Store digest"
    );
}
