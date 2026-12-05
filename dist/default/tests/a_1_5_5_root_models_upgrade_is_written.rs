// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The first boot's upgrade WRITES a 1.5.5 document whose root `models:` the LLM plane adopts
//! (UPG-WRITER-KEEP; R32 job 72805 refused it BUSBAR-9007 VERIFY "could not keep config.yaml's
//! authored text at `models.test-model.provider`"), through the real default binary: a document
//! with root `providers:` and `models:` and no `pools:` boots, and config.yaml is rewritten
//! stamped, the model at `pools.models`, no root `models:` left, and every line the upgrade does
//! not move kept as the operator wrote it, comments included.

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use busbar_plugin_sdk::yaml::prelude::{Value, ValueExt as _};

fn workdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-1-5-5-models-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// The operator's comment on a line the upgrade does not move.
const KEPT: &str = "    api_key: none   # the mock takes no key\n";

/// A 1.5.5 document (no `config_version`): the operator token by reference, one keyless provider
/// and its model at the root, no pool, and nothing of any other plane.
fn config_1_5_5(data: u16, admin: u16, signing: &str) -> String {
    format!(
        "listen: \"127.0.0.1:{data}\"
admin_listen: \"127.0.0.1:{admin}\"
listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}
admin_require_mtls: false
store: {{ module: memory }}
identity-providers:
  admin-tokens:
    module: admin-tokens
    token: {{ env: BUSBAR_ADMIN_TOKEN }}
auth:
  chain: [keys]
  signing_key: {{ file: \"{signing}\" }}
  admin_auth: [admin-tokens]
providers:
  mock:
{KEPT}models:
  test-model:
    provider: mock
"
    )
}

#[test]
fn a_1_5_5_root_models_document_boots_and_its_upgrade_is_written_keeping_its_text() {
    let dir = workdir();
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        config_1_5_5(data, admin, &signing.display().to_string()),
    )
    .expect("write config.yaml");
    let providers = dir.join("providers.yaml");
    // `error_map` is required on a written catalog entry (the plane's provider schema).
    std::fs::write(
        &providers,
        "mock:\n  protocol: openai\n  base_url: \"http://127.0.0.1:9\"\n  error_map: {}\n",
    )
    .expect("write providers.yaml");
    let _ = common::boot::migrate(&config);
    let mut gateway =
        common::chat_spend::Gateway::spawn(&dir, &config, &providers, data, admin, &[]);
    let log = gateway.log.clone();
    let _dump = common::boot::DumpOnPanic(&log);
    gateway
        .ready()
        .unwrap_or_else(|log| panic!("the 1.5.5 document boots migrated; log:\n{log}"));

    // The upgraded document is written once every instance has opened.
    let deadline = Instant::now() + Duration::from_secs(30);
    let written = loop {
        let text = std::fs::read_to_string(&config).expect("config.yaml");
        if text.contains("config_version") {
            break text;
        }
        assert!(
            gateway.child.try_wait().expect("try_wait").is_none(),
            "the node exited before config.yaml was written; log:\n{}",
            gateway.log()
        );
        assert!(
            Instant::now() < deadline,
            "config.yaml was never written upgraded:\n{text}\nlog:\n{}",
            gateway.log()
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    let doc: Value = busbar_plugin_sdk::yaml::from_str(&written).expect("the written YAML");
    assert_eq!(
        (
            doc.at("pools")
                .at("models")
                .at("test-model")
                .at("provider")
                .as_str(),
            doc.get("models").is_some(),
            written.contains(&format!("providers:\n  mock:\n{KEPT}")),
        ),
        (Some("mock"), false, true),
        "(pools.models.test-model.provider, root models left, the provider's lines and comment \
         kept): the upgrade is written keeping the operator's text; document:\n{written}\nlog:\n{}",
        gateway.log()
    );
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
}
