// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OAUTH-CORE S12/S14 on the real binary, as DESIGN-REFINE R22 settles the settings block: the
//! issuer's settings stay the documented top-level `oauth_as:` block (optional, judged by the
//! issuer), `auth.issuance` is no key, and the upgrade writes nothing for the block.
//!
//! - A 1.5.5 deployment with an `oauth_as:` block boots through the first boot's upgrade, keeps the
//!   block as written, and restarts on the written document serving its metadata under
//!   `public_url`.
//! - A 1.6.0 deployment with an `oauth_as:` block boots with no rewrite and serves its metadata; the
//!   same settings under `auth.issuance` are refused, naming the key.
//!
//! Every fact here crossed a socket or the command line of the real binary.

#![cfg(unix)]
#![cfg(linked_section_tools)]

mod common;
mod e2e_support;

use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use busbar_contract::json::JsonValueTrait as _;
use busbar_contract::yaml::prelude::{Value as Yaml, ValueExt as _};
use common::chat_spend::Gateway;
use e2e_support::{send, Deployment};

const METADATA: &str = "/.well-known/oauth-authorization-server";

/// `busbar --validate` over `config`, as an operator runs it: `(succeeded, stdout + stderr)`.
fn validate(config: &Path) -> (bool, String) {
    let out = std::process::Command::new(common::boot::exe())
        .arg("--validate")
        .env("BUSBAR_CONFIG", config)
        .env_remove("BUSBAR_PROVIDERS")
        .env("BUSBAR_ADMIN_TOKEN", e2e_support::ADMIN_TOKEN)
        .env("MOCK_KEY", "k")
        .output()
        .expect("run busbar --validate");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// The issuer's metadata on the data listener at `port`, naming `public_url` as the issuer.
fn assert_serves_metadata(port: u16, public_url: &str, log: impl Fn() -> String) {
    let reply = send(port, "GET", METADATA, &[], b"");
    assert_eq!(
        reply.status,
        200,
        "the issuer serves its metadata ({}); log:\n{}",
        reply.text(),
        log()
    );
    let document = reply.json();
    assert_eq!(
        document["issuer"].as_str(),
        Some(public_url),
        "the issuer is public_url exactly: {document}"
    );
}

fn workdir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-issuer-always-on-{}-{tag}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// The 1.5.5 document: no `config_version`, `public_url`, a keyless provider, the flat `tools:`
/// block's audience (the resource the issuer grants for) and the `oauth_as:` block naming the
/// 1.5.5 `issuer` key beside its scope ceiling.
fn document_1_5_5(data: u16, admin: u16, signing: &Path) -> String {
    format!(
        r#"listen: "127.0.0.1:{data}"
admin_listen: "127.0.0.1:{admin}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_require_mtls: false
store: {{ module: memory }}
public_url: "http://127.0.0.1:{data}"
identity-providers:
  admin-tokens:
    module: admin-tokens
    token: {{ env: BUSBAR_ADMIN_TOKEN }}
auth:
  chain: [keys]
  signing_key: {{ file: "{signing}" }}
  admin_auth: [admin-tokens]
providers:
  mock:
    api_key: none
models:
  test-model:
    provider: mock
per_request_fee: 0
tools:
  canonical_uri: "http://127.0.0.1:{data}/mcp"
oauth_as:
  issuer: "http://127.0.0.1:{data}"
  default_grant: [read]
"#,
        signing = signing.display(),
    )
}

/// Start the binary on `config` and wait until both listeners accept; the log on a refusal.
fn spawn_ready(dir: &Path, config: &Path, data: u16, admin: u16) -> Result<Gateway, String> {
    let providers = config.with_file_name("providers.yaml");
    let mut gateway = Gateway::spawn(dir, config, &providers, data, admin, &[]);
    gateway.ready()?;
    let deadline = Instant::now() + Duration::from_secs(60);
    while TcpStream::connect(("127.0.0.1", admin)).is_err() {
        if Instant::now() >= deadline {
            return Err(gateway.log());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(gateway)
}

/// The `oauth_as:` block of a YAML document.
fn oauth_as_block(text: &str) -> Option<Yaml> {
    busbar_contract::yaml::from_str::<Yaml>(text)
        .expect("the document is YAML")
        .get("oauth_as")
        .cloned()
}

#[test]
fn a_1_5_5_config_with_oauth_as_boots_after_migrate() {
    let dir = workdir("1-5-5");
    let log = dir.join("gateway.log");
    let _dump = common::boot::DumpOnPanic(&log);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    let config = dir.join("config.yaml");
    let source = document_1_5_5(data, admin, &signing);
    std::fs::write(&config, &source).expect("write config.yaml");
    std::fs::write(
        dir.join("providers.yaml"),
        "mock:\n  protocol: openai\n  base_url: \"http://127.0.0.1:9\"\n  error_map: {}\n",
    )
    .expect("write providers.yaml");
    let public_url = format!("http://127.0.0.1:{data}");

    let first = spawn_ready(&dir, &config, data, admin).unwrap_or_else(|log| {
        panic!("the 1.5.5 deployment boots through its upgrade; log:\n{log}")
    });
    let migrated = std::fs::read_to_string(&config).expect("the upgraded config.yaml");
    assert!(
        busbar_contract::yaml::from_str::<Yaml>(&migrated)
            .expect("the upgraded YAML")
            .get("config_version")
            .is_some(),
        "the first boot stamped the upgraded document:\n{migrated}"
    );
    assert_eq!(
        oauth_as_block(&migrated),
        oauth_as_block(&source),
        "the upgrade keeps the oauth_as: block as written (R22):\n{migrated}"
    );
    assert_serves_metadata(data, &public_url, || first.log());
    drop(first);

    // The restart on the written document: an upgrade that stamped what it cannot load fails here.
    let restarted = spawn_ready(&dir, &config, data, admin)
        .unwrap_or_else(|log| panic!("the upgraded document restarts; log:\n{log}"));
    assert_eq!(
        std::fs::read_to_string(&config).expect("config.yaml"),
        migrated,
        "the restart rewrites nothing"
    );
    assert_serves_metadata(data, &public_url, || restarted.log());
    drop(restarted);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_1_6_0_config_with_oauth_as_boots_unchanged_and_auth_issuance_is_refused() {
    let deployment = Deployment::new("issuer-1-6-0").section(
        "tools:\n  canonical_uri: \"http://127.0.0.1:{data_port}/mcp\"\n  \
         routes:\n    \"2\": { audience: \"http://127.0.0.1:{data_port}/mcp\" }\n\
         oauth_as: { default_grant: [read] }\n",
    );
    let public_url = deployment.public_url();
    let node = deployment.boot();
    let written = std::fs::read_to_string(node.config_path()).expect("the node's config reads");
    assert!(
        written.contains("oauth_as: { default_grant: [read] }"),
        "the deployment carries the block: {written}"
    );
    assert_serves_metadata(node.data, &public_url, || node.log());
    assert_eq!(
        std::fs::read_to_string(node.config_path()).expect("the node's config reads"),
        written,
        "a 1.6.0 document with oauth_as: boots with no rewrite"
    );
    let (valid, out) = validate(&node.config_path());
    assert!(valid, "the served deployment validates: {out}");

    // The same settings under `auth.issuance`: no such key, and the refusal names it.
    let refused = node.config_path().with_file_name("config-issuance.yaml");
    let moved = written
        .replace("oauth_as: { default_grant: [read] }\n", "")
        .replacen(
            "\nauth:\n",
            "\nauth:\n  issuance: { default_grant: [read] }\n",
            1,
        );
    assert!(moved.contains("  issuance: "), "{moved}");
    std::fs::write(&refused, &moved).expect("write the auth.issuance deployment");
    let (valid, out) = validate(&refused);
    assert!(
        !valid,
        "auth.issuance is not a key; the deployment is refused, not served: {out}"
    );
    assert!(
        out.contains("issuance"),
        "the refusal names the key it refuses: {out}"
    );
}
