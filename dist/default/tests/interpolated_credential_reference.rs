// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AN INTERPOLATED PROVIDER CREDENTIAL IS HELD AS ITS REFERENCE, NEVER ITS BYTES, on the real
//! binary (OWED-095 F:154, re-homed from the deleted root test
//! `an_interpolated_credential_reaches_a_door_plane_as_its_reference_never_its_bytes`).
//!
//! The deployment writes its provider credential as `${VAR}` (1.5.5's interpolation form, which
//! 1.6 keeps): the composition root interpolates it, and the filled-value ledger binds the
//! credential position back to its reference before any settings leave the root. The run boots the
//! default binary with the variable set in ITS OWN process environment only, reads every admin
//! configuration surface, reloads a changed configuration (every plane section refreshed), reads
//! them again, and stops the node. The planted value (as written, hex and base64) must appear in
//! none of those reads and nowhere in the node's debug log.
//!
//! Not vacuous: the boot itself proves the variable was read (an unset `${VAR}` is a fatal boot
//! error, docs/configuration.md "Error cases"); each read names the provider the credential
//! belongs to, and the reread names the model the reload added, so the documents scanned are the
//! ones holding the credential at open and after refresh.

#![cfg(unix)]
#![cfg(linked_section_pools)]

mod common;

use base64::Engine as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The operator's token on this node.
const ADMIN_TOKEN: &str = "interpolated-credential-reference-admin";

/// The variable the provider credential is interpolated from: set on the node's process only.
const KEY_VAR: &str = "BUSBAR_SEC_INTERP_REF_PROVIDER_KEY";

/// Long and unlike anything else in the run, so a match is the secret and not chance.
const SECRET: &str = "sk-interp-ref-PLAINTEXT-5c1e9a07b3d24f68e0a1";

/// The provider the credential belongs to, and the models naming it at boot and after the reload.
const PROVIDER: &str = "interpref";
const MODEL: &str = "interpref-model";
const RELOADED_MODEL: &str = "interpref-model-reloaded";

/// The admin configuration reads an operator (and the Console) makes.
const CONFIG_READS: [&str; 6] = [
    "/api/v1/admin/config",
    "/api/v1/admin/config/settings",
    "/api/v1/admin/config/tree",
    "/api/v1/admin/config/versions",
    "/api/v1/admin/kinds/plane/instances",
    "/api/v1/admin/kinds/core/instances/routing",
];

/// Every form the planted value could leak in.
fn planted_forms() -> [String; 3] {
    [
        SECRET.to_owned(),
        hex::encode(SECRET.as_bytes()),
        base64::engine::general_purpose::STANDARD.encode(SECRET.as_bytes()),
    ]
}

fn assert_no_secret(surface: &str, text: &str) {
    for form in planted_forms() {
        assert!(
            !text.contains(&form),
            "the interpolated provider credential's bytes appear in {surface}"
        );
    }
}

fn fixture_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-interpolated-credential-reference-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
    ));
    std::fs::create_dir_all(&dir).expect("the fixture directory");
    dir
}

/// The deployment: one provider whose credential is `${KEY_VAR}`, and the models naming it.
fn config_yaml(data: u16, admin: u16, signing: &Path, models: &[&str]) -> String {
    let mut text = format!(
        r#"config_version: 1
listen: "127.0.0.1:{data}"
admin_listen: "127.0.0.1:{admin}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_require_mtls: false
store: {{module: memory}}
public_url: "http://127.0.0.1:{data}"
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{sha}" }}
auth:
  chain: [keys]
  signing_key: {{ file: "{signing}" }}
  admin_auth: [admin-tokens]
providers:
  {PROVIDER}:
    api_key: "${{{KEY_VAR}}}"
models:
"#,
        sha = common::plugins::sha256(ADMIN_TOKEN.as_bytes()),
        signing = signing.display(),
    );
    for model in models {
        text.push_str(&format!("  {model}:\n    provider: {PROVIDER}\n"));
    }
    text
}

fn wait_for(budget: Duration, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    done()
}

/// Every admin configuration read, each scanned; `names` must appear in the full configuration.
fn read_config_surfaces(admin: u16, when: &str, names: &[&str]) {
    for path in CONFIG_READS {
        let (status, body) = common::chat_spend::http(admin, "GET", path, Some(ADMIN_TOKEN), None);
        assert!(status != 0, "{when}: the admin listener answered {path}");
        assert_no_secret(&format!("GET {path} {when} ({status})"), &body);
        if path == "/api/v1/admin/config" {
            assert_eq!(
                status, 200,
                "{when}: the configuration read is served: {body}"
            );
            for name in names {
                assert!(
                    body.contains(name),
                    "{when}: the configuration read names `{name}`, so the document holding the \
                     credential is the one scanned: {body}"
                );
            }
        }
    }
}

#[test]
fn an_interpolated_credential_of_a_provider_is_held_as_its_reference_at_open_and_reload_never_its_bytes(
) {
    let dir = fixture_dir();
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    // Never dialled: nothing here sends a call, so no far end is needed and none can be keyed.
    std::fs::write(
        dir.join("providers.yaml"),
        format!(
            "{PROVIDER}:\n  protocol: openai\n  base_url: \"https://127.0.0.1:{}\"\n  error_map: {{}}\n",
            common::boot::free_port()
        ),
    )
    .expect("write providers.yaml");
    let config = dir.join("config.yaml");
    std::fs::write(&config, config_yaml(data, admin, &signing, &[MODEL]))
        .expect("write config.yaml");
    let config_text = std::fs::read_to_string(&config).expect("config.yaml reads");
    assert!(
        config_text.contains(&format!("api_key: \"${{{KEY_VAR}}}\""))
            && !config_text.contains(SECRET),
        "the deployment writes the credential only as its interpolation"
    );

    let log_path = dir.join("node.log");
    let log = std::fs::File::create(&log_path).expect("the node's log");
    let mut node = common::boot::Reap(
        Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", &config)
            .env_remove("BUSBAR_PROVIDERS")
            .env(KEY_VAR, SECRET)
            .env("RUST_LOG", "debug")
            .stdin(Stdio::null())
            .stdout(log.try_clone().expect("the node's log, twice"))
            .stderr(log)
            .spawn()
            .expect("spawn busbar"),
    );
    let _dump = common::boot::DumpOnPanic(&log_path);
    let read_log = || std::fs::read_to_string(&log_path).unwrap_or_default();
    let served = wait_for(Duration::from_secs(60), || {
        if let Some(status) = node.try_wait().expect("try_wait") {
            panic!("busbar exited before serving ({status:?})");
        }
        common::boot::log_shows_data_and_admin_listening(&read_log())
            && common::boot::healthz_answers(data)
    });
    assert!(
        served,
        "busbar serves a deployment whose provider credential is interpolated"
    );

    read_config_surfaces(admin, "at open", &[PROVIDER, MODEL]);

    // A changed configuration, so the reload builds a new generation and refreshes every plane.
    std::fs::write(
        &config,
        config_yaml(data, admin, &signing, &[MODEL, RELOADED_MODEL]),
    )
    .expect("rewrite config.yaml");
    let (status, body) = common::chat_spend::http(
        admin,
        "POST",
        "/api/v1/admin/config/reload",
        Some(ADMIN_TOKEN),
        None,
    );
    assert_no_secret(
        &format!("POST /api/v1/admin/config/reload ({status})"),
        &body,
    );
    assert!(
        status < 300,
        "the changed configuration reloads: {status} {body}"
    );
    read_config_surfaces(
        admin,
        "after the reload",
        &[PROVIDER, MODEL, RELOADED_MODEL],
    );

    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(node.id().to_string())
        .status();
    if !wait_for(Duration::from_secs(30), || {
        node.try_wait().expect("try_wait").is_some()
    }) {
        let _ = node.kill();
    }
    let _ = node.wait();
    let log_text = read_log();
    assert!(
        log_text.contains("DEBUG"),
        "the node logged at debug, so the log under test is the verbose one"
    );
    assert_no_secret("the node's log", &log_text);
    let _ = std::fs::remove_dir_all(&dir);
}
