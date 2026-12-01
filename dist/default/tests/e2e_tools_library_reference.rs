// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PV-1-WIRE: a plane registration naming a `providers:` entry resolves against the deployment's providers
//! library, on the real binary. The MCP plane (`tools:`) declares the dialect word `mcp`, so the operator's
//! `microsoft-learn-mcp` (the catalog's `mcp` entry, stated in config.yaml with `api_key: none`) is its own and a
//! server may name it (`provider: microsoft-learn-mcp`); an entry another plane speaks (`protocol: anthropic`)
//! and a name the operator's document does not state are refused, naming the entry, never a value.

#![cfg(unix)]
#![cfg(linked_section_tools)]

use crate::common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const ADMIN_TOKEN_SHA256: &str = "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";

/// The catalog file: one MCP entry, one entry another plane speaks, one the operator does not state.
const CATALOG: &str = r#"microsoft-learn-mcp:
  protocol: mcp
  url: https://learn.microsoft.com/api/mcp
cloudflare-docs-mcp:
  protocol: mcp
  url: https://docs.mcp.cloudflare.com/mcp
anthropic:
  protocol: anthropic
  base_url: https://api.anthropic.com
"#;

/// A stamped deployment whose `tools:` section registers one server naming `provider`, in its own directory.
fn written(tag: &str, provider: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-e2e-tools-library-{tag}-{}-{}",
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
auth:
  chain: [keys]
  signing_key: {{ file: "{signing}" }}
  admin_auth: [admin-tokens]
providers:
  microsoft-learn-mcp:
    api_key: none
  anthropic:
    api_key: none
tools:
  format: 2
  servers:
    learn:
      provider: {provider}
      core_upstream: true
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
fn a_tools_server_naming_the_operators_mcp_entry_validates() {
    let (valid, said) = validate(&written("own", "microsoft-learn-mcp"));
    assert!(valid, "--validate: {said}");
}

#[test]
fn a_tools_server_naming_another_planes_entry_is_refused() {
    let (valid, said) = validate(&written("cross", "anthropic"));
    assert!(
        !valid,
        "--validate accepted a cross-plane reference: {said}"
    );
    assert!(
        said.contains("speaks protocol `anthropic`"),
        "--validate names the entry's protocol: {said}"
    );
}

#[test]
fn a_tools_server_naming_an_entry_the_operator_does_not_state_is_refused() {
    let (valid, said) = validate(&written("unstated", "cloudflare-docs-mcp"));
    assert!(!valid, "--validate accepted an unstated entry: {said}");
    assert!(
        said.contains("`providers.cloudflare-docs-mcp`, which is not configured"),
        "--validate names the entry: {said}"
    );
}
