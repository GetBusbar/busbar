// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A3-LIBRARY-CREDENTIAL-DOCS: the credential examples of docs/providers.md (MCP servers), run through the real
//! `--validate`. A registration does not present its library entry's `api_key`, so the old documented example
//! (`github-mcp: {api_key: {env: GITHUB_TOKEN}}`) is refused, and the refusal shows the two forms that work: a
//! static operator credential is `providers.<p>.auth: <instance>`, a per-caller credential is token exchange.
//! The documented keyless entry and the rewritten credentialed entry validate.

#![cfg(unix)]
#![cfg(linked_section_tools)]

use crate::common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const ADMIN_TOKEN_SHA256: &str = "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";

/// The shipped rows the docs name, as the catalog states them (`github-mcp` states `auth: bearer`).
const CATALOG: &str = r#"microsoft-learn-mcp:
  protocol: mcp
  url: https://learn.microsoft.com/api/mcp
github-mcp:
  protocol: mcp
  url: https://api.githubcopilot.com/mcp/
  auth: bearer
"#;

/// A stamped deployment: `providers` is the operator's `providers:` body, `identity` extra `identity-providers:`
/// entries, `server` the provider the one tools server names.
fn written(tag: &str, identity: &str, providers: &str, server: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-e2e-library-credential-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    let signing = common::chat_spend::signing_key(&dir);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    std::fs::write(dir.join("providers.yaml"), CATALOG).expect("write providers.yaml");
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
{identity}auth:
  chain: [keys]
  signing_key: {{ file: "{signing}" }}
  admin_auth: [admin-tokens]
providers:
{providers}tools:
  format: 2
  servers:
    docs:
      provider: {server}
      pin:
        mechanism: unpinned
"#,
            signing = signing.display(),
        ),
    )
    .expect("write config.yaml");
    config
}

/// `--validate`'s exit status and everything it printed.
fn validate(config: &Path) -> (bool, String) {
    let out = Command::new(common::boot::exe())
        .env("BUSBAR_CONFIG", config)
        .env_remove("BUSBAR_PROVIDERS")
        .env("GITHUB_TOKEN", "validate-only")
        .stdin(Stdio::null())
        .arg("--validate")
        .output()
        .expect("run --validate");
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
fn the_old_documented_api_key_example_is_refused_and_names_auth_and_token_exchange() {
    let config = written(
        "old",
        "",
        "  github-mcp:\n    api_key: { env: GITHUB_TOKEN }\n",
        "github-mcp",
    );
    let (valid, said) = validate(&config);
    assert!(
        !valid,
        "--validate accepted an api_key on an MCP entry: {said}"
    );
    assert!(
        said.contains("api_key"),
        "the refusal names api_key: {said}"
    );
    assert!(
        said.contains("providers.<name>.auth") || said.contains("`auth:"),
        "the refusal shows the `auth:` form: {said}"
    );
    assert!(
        said.contains("token exchange"),
        "the refusal points a per-caller credential at token exchange: {said}"
    );
}

#[test]
fn the_documented_keyless_entry_validates() {
    let config = written(
        "keyless",
        "",
        "  microsoft-learn-mcp:\n    api_key: none\n",
        "microsoft-learn-mcp",
    );
    let (valid, said) = validate(&config);
    assert!(valid, "--validate: {said}");
}

#[test]
fn the_rewritten_credentialed_example_validates_over_the_shipped_bearer_row() {
    let config = written(
        "new",
        "  gh:\n    module: auth-header\n    settings:\n      style: bearer\n      credential: { env: GITHUB_TOKEN }\n",
        "  github-mcp:\n    auth: gh\n",
        "github-mcp",
    );
    let (valid, said) = validate(&config);
    assert!(valid, "--validate: {said}");
}
