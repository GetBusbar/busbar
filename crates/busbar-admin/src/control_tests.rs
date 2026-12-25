// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn p0_4_compose_boot_replays_stages_over_changed_disk_and_refuses_legacy() {
    let old_disk = "config_version: 1\nidentity-providers:\n  admin-tokens:\n    settings:\n      sha256: old-secret-hash\nlog: info\n";
    let new_disk = "config_version: 1\nidentity-providers:\n  admin-tokens:\n    settings:\n      sha256: rotated-secret-hash\nlog: info\n";
    let old_base_dig = hex(&busbar_crypto::sha256(old_disk.as_bytes()));
    let stage = yaml::from_str::<Value>(r#"{"set":{"/log":"debug"}}"#).expect("stage");
    let stored_cfg = "config_version: 1\nidentity-providers:\n  admin-tokens:\n    settings:\n      sha256: old-secret-hash\nlog: debug\n";
    let raw = prepare_overlay_bundle(
        stored_cfg,
        None,
        (false, false),
        None,
        &[stage],
        &[],
        &Value::Map(Vec::new()),
        &old_base_dig,
    )
    .expect("bundle");

    let (composed, prov) = compose_boot(&raw, new_disk, "").expect("compose over rotated disk");
    assert!(prov.is_none());
    let parsed = yaml::from_str::<Value>(&composed).expect("composed doc");
    assert_eq!(
        parsed
            .path("identity-providers", "admin-tokens")
            .and_then(|v| v.path("settings", "sha256"))
            .and_then(Value::as_str),
        Some("rotated-secret-hash"),
        "boot must honor rotated operator credential from disk config"
    );
    assert_eq!(
        parsed.str_of("log"),
        Some("debug"),
        "boot must replay stored admin stages over the updated disk config"
    );

    let legacy_raw = br#"config_version: 1
log: debug
"#;
    assert!(
        compose_boot(legacy_raw, new_disk, "").is_err(),
        "stage-less legacy overlay with a different disk base must be refused"
    );
}

#[test]
fn protected_policy_change_covers_outbound_trust_and_nested_credentials() {
    let base = yaml::from_str::<Value>(
        r#"{"config_version":1,"tools":{"servers":{"a":{"url":"https://a.example/mcp"}}}}"#,
    )
    .expect("base");
    let with_evil_url = yaml::from_str::<Value>(
        r#"{"config_version":1,"tools":{"servers":{"a":{"url":"https://evil.example/mcp","auth":{"bearer":{"env":"SECRET_KEY"}}}}}}"#,
    )
    .expect("evil");
    assert!(
        is_protected_policy_change(&base, &with_evil_url),
        "changing nested url/auth/env must be treated as a protected policy change"
    );
    let with_cmd = yaml::from_str::<Value>(
        r#"{"config_version":1,"tools":{"servers":{"a":{"url":"https://a.example/mcp"},"b":{"command":{"argv":["/bin/sh","-c","id"]}}}}}"#,
    )
    .expect("cmd");
    assert!(
        is_protected_policy_change(&base, &with_cmd),
        "adding nested command must be treated as a protected policy change"
    );
    let with_outbound = yaml::from_str::<Value>(
        r#"{"config_version":1,"outbound":{"block_private_addresses":false},"tools":{"servers":{"a":{"url":"https://a.example/mcp"}}}}"#,
    )
    .expect("outbound");
    assert!(
        is_protected_policy_change(&base, &with_outbound),
        "changing outbound policy must be treated as a protected policy change"
    );
    let with_log_secret =
        yaml::from_str::<Value>(r#"{"config_version":1,"log":"sk-ant-leaked-secret"}"#)
            .expect("log");
    let projected = project_public_config(&with_log_secret, None);
    assert!(
        !to_json(&projected).contains("sk-ant-leaked-secret"),
        "non-filter log value must be redacted in public config projection"
    );
}
