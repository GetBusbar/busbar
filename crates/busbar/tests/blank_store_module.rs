// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A blank `store.module` names no image: `busbar --validate` reports the validator's BUSBAR-3120
//! ("store.module must be non-empty"), not a missing bootstrap image (BUSBAR-3015).

use std::process::Command;

const CONFIG: &str = "config_version: 1\n\
listen: \"127.0.0.1:0\"\n\
admin_listen: \"127.0.0.1:0\"\n\
listen_insecure_transport: {\"accept\":[\"plaintext\"],\"reason\":\"Loopback signoff fixture\"}\n\
admin_listen_insecure_transport: {\"accept\":[\"plaintext\"],\"reason\":\"Loopback signoff fixture\"}\n\
auth: {\"chain\":[\"anonymous\"]}\n\
providers: {}\n\
store: {\"module\":\"\"}\n";

#[test]
fn a_blank_store_module_is_refused_as_3120_not_as_a_missing_bootstrap_image() {
    let dir = std::env::temp_dir().join(format!("busbar-blank-store-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let config = dir.join("config.yaml");
    std::fs::write(&config, CONFIG).expect("write config");
    std::fs::write(dir.join("providers.yaml"), "{}\n").expect("write providers");
    let out = Command::new(env!("CARGO_BIN_EXE_busbar"))
        .arg("--validate")
        .arg("--config")
        .arg(&config)
        .current_dir(&dir)
        .env_remove("BUSBAR_CONFIG")
        .output()
        .expect("run busbar --validate");
    let _ = std::fs::remove_dir_all(&dir);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains(
            "BUSBAR-3120: store.module must be non-empty; name the configured Store plugin."
        ),
        "{text}"
    );
    assert!(!text.contains("no admitted bootstrap image"), "{text}");
}
