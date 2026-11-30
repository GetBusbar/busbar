// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `--validate` judges the secret references inside a plane's upstream registrations as boot does
//! (GetBusbar/busbar#431): `<plane>.<registration>.auth` (`bearer`, `api_key.secret`,
//! `token_exchange.subject_token`), `command.env` and `tls.client_identity` were never walked by the validate
//! path, so an unset `env:` or a missing `file:` passed `--validate` and failed at boot or first use.

#![cfg(unix)]
#![cfg(linked_section_agents)]

use crate::common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const ADMIN_TOKEN_SHA256: &str = "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";
const ISSUER_KEY: &str = "MCowBQYDK2VwAyEAwaeFsg2AcaNLErUxrLhnt8SnYLoWai+5JzdzFCWRelI=";

/// A stamped deployment whose `agents:` section registers `billing` with `auth` as written.
fn written(tag: &str, auth: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "busbar-e2e-validate-upstream-secrets-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    let signing = common::chat_spend::signing_key(&dir);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    std::fs::write(dir.join("providers.yaml"), "{}\n").expect("write providers.yaml");
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        format!(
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
    settings: {{ sha256: "{ADMIN_TOKEN_SHA256}" }}
auth:
  chain: [keys]
  signing_key: {{ file: "{signing}" }}
  admin_auth: [admin-tokens]
providers: {{}}
agents:
  format: 2
  agents:
    billing:
      url: "http://127.0.0.1:{port}/a2a"
      allow_private: true
      pin: jws_issuer_key
      auth: {auth}
trust:
  agents:
    billing:
      root: {{ mechanism: jws_issuer_key, key: "{ISSUER_KEY}" }}
"#,
            signing = signing.display(),
            port = common::boot::free_port(),
        ),
    )
    .expect("write config.yaml");
    (dir, config)
}

/// `--validate`'s exit status and everything it printed.
fn validate(config: &Path, token: Option<&str>) -> (bool, String) {
    let mut command = Command::new(common::boot::exe());
    command
        .env("BUSBAR_CONFIG", config)
        .env_remove("BUSBAR_PROVIDERS")
        .env_remove("UNSET_UPSTREAM_VAR")
        .env_remove("SET_UPSTREAM_VAR")
        .stdin(Stdio::null());
    if let Some(token) = token {
        command.env("SET_UPSTREAM_VAR", token);
    }
    let out = command.arg("--validate").output().expect("run --validate");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
fn an_unset_env_bearer_in_a_registration_is_refused_by_validate() {
    let (_dir, config) = written("bearer-env", "{ bearer: { env: UNSET_UPSTREAM_VAR } }");
    let (valid, said) = validate(&config, None);
    assert!(!valid, "--validate accepts an unset env bearer: {said}");
    assert!(
        said.contains("UNSET_UPSTREAM_VAR"),
        "names the variable: {said}"
    );
    assert!(said.contains("billing"), "names the registration: {said}");
}

#[test]
fn a_missing_file_api_key_secret_in_a_registration_is_refused_by_validate() {
    let (dir, config) = written(
        "apikey-file",
        &format!(
            "{{ api_key: {{ header: x-api-key, secret: {{ file: \"{}\" }} }} }}",
            "/nonexistent/busbar-upstream-secret"
        ),
    );
    let _ = &dir;
    let (valid, said) = validate(&config, None);
    assert!(!valid, "--validate accepts a missing file secret: {said}");
    assert!(
        said.contains("/nonexistent/busbar-upstream-secret") || said.contains("billing"),
        "names the registration or file: {said}"
    );
}

#[test]
fn a_set_env_bearer_in_a_registration_validates() {
    let (_dir, config) = written("bearer-set", "{ bearer: { env: SET_UPSTREAM_VAR } }");
    let (valid, said) = validate(&config, Some("a-token"));
    assert!(valid, "--validate refuses a resolvable bearer: {said}");
}
