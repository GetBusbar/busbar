// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The A2A plane (instance `a2a`, section `agents:`) refuses `upstream_credentials: passthrough`, on the real
//! binary's `--validate`: forwarding a caller's busbar credential to a third-party agent hands that agent a working
//! busbar credential (busbar-plane-a2a plane-agents/src/migrate.rs REFUSE_PASSTHROUGH). Core lifts the word out of
//! every registration (crates/busbar-kernel/src/upstreams/declared.rs CORE_KEYS) and out of the section default
//! (crates/busbar-contract/src/section.rs), so the plane never sees it; core's own refusal
//! (crates/busbar-kernel/src/config/plane_sections.rs refuse_registration_forwarding_caller_credential) fires only
//! for a declaration with `caller_credential_refusal`, which every native plane leaves None
//! (crates/busbar-kernel/src/off_path/plane_registry.rs). Each case's control, the same document with `own`, validates.

#![cfg(unix)]
#![cfg(linked_section_agents)]

use crate::common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// An Ed25519 SubjectPublicKeyInfo, standard base64: public material an operator pins.
const ISSUER_KEY: &str = "MCowBQYDK2VwAyEAwaeFsg2AcaNLErUxrLhnt8SnYLoWai+5JzdzFCWRelI=";
const ADMIN_TOKEN_SHA256: &str = "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";
/// The registered agent.
const AGENT: &str = "billing";

/// A stamped deployment with `sections` appended, written to its own directory; its config.yaml's path.
fn written(tag: &str, sections: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "busbar-a2a-passthrough-{tag}-{}-{}",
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
{sections}"#,
            signing = signing.display(),
        ),
    )
    .expect("write config.yaml");
    (dir, config)
}

/// `--validate`'s exit status and everything it printed.
fn validate(config: &Path) -> (bool, String) {
    let out = Command::new(common::boot::exe())
        .arg("--validate")
        .env("BUSBAR_CONFIG", config)
        .env_remove("BUSBAR_PROVIDERS")
        .stdin(Stdio::null())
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

/// The documented `agents:` section registering [`AGENT`] (pinned by `jws_issuer_key`, its root in core's
/// `trust:`), with `section_line` written at the section's top and `agent_line` in the registration.
fn agents(section_line: &str, agent_line: &str) -> String {
    format!(
        "agents:\n  format: 2\n{section_line}  agents:\n    {AGENT}:\n      url: \"http://127.0.0.1:{port}/a2a\"\n      \
         allow_private: true\n      pin: jws_issuer_key\n{agent_line}\
         trust:\n  agents:\n    {AGENT}:\n      root: {{ mechanism: jws_issuer_key, key: \"{ISSUER_KEY}\" }}\n",
        port = common::boot::free_port(),
    )
}

#[test]
fn a2a_registration_passthrough_is_refused_at_validate() {
    // The control: the same registration with `own` validates, so the fixture is sound.
    let (dir, config) = written("reg-own", &agents("", "      upstream_credentials: own\n"));
    let (valid, said) = validate(&config);
    assert!(valid, "the control (`own`) validates: {said}");
    let _ = std::fs::remove_dir_all(dir);

    let (dir, config) = written(
        "reg-passthrough",
        &agents("", "      upstream_credentials: passthrough\n"),
    );
    let (valid, said) = validate(&config);
    assert!(
        !valid,
        "an a2a registration forwarding the caller's busbar credential validates: {said}"
    );
    assert!(
        said.contains("passthrough"),
        "the refusal names the word: {said}"
    );
    assert!(
        said.contains(&format!("agents.{AGENT}"))
            || said.contains(&format!("agents.agents.{AGENT}")),
        "the refusal names the registration: {said}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a2a_section_default_passthrough_is_refused_at_validate() {
    // The control: the same section default with `own` validates, so the fixture is sound.
    let (dir, config) = written("sec-own", &agents("  upstream_credentials: own\n", ""));
    let (valid, said) = validate(&config);
    assert!(valid, "the control (`own`) validates: {said}");
    let _ = std::fs::remove_dir_all(dir);

    let (dir, config) = written(
        "sec-passthrough",
        &agents("  upstream_credentials: passthrough\n", ""),
    );
    let (valid, said) = validate(&config);
    assert!(
        !valid,
        "an a2a section default forwarding the caller's busbar credential validates: {said}"
    );
    assert!(
        said.contains("passthrough"),
        "the refusal names the word: {said}"
    );
    assert!(
        said.contains("agents"),
        "the refusal names the section: {said}"
    );
    let _ = std::fs::remove_dir_all(dir);
}
