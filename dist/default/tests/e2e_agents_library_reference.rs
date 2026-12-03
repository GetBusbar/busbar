// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A3 F4: an `agents:` registration naming a `providers:` entry resolves against the deployment's providers
//! library, on the real binary, as `tools:` servers do (e2e_tools_library_reference.rs). The A2A plane declares the
//! dialect word `a2a`, so the operator's `billing-a2a` (a catalog entry with `protocol: a2a`, stated in config.yaml
//! with `api_key: none`) is its own and an agent may name it (`provider: billing-a2a`, no `url`); an entry another
//! plane speaks (`protocol: anthropic`) and a name the operator's document does not state are refused, naming the
//! entry, never a value. The connection is the entry's, its TLS included: an agent pinned `cert_spki` whose
//! provider states `tls.pin_spki` has an authenticity root core holds, so its item approvals validate and boot;
//! the same agent under a provider stating no pin approves nothing, and both refuse them.

#![cfg(unix)]
#![cfg(linked_section_agents)]

use crate::common;

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const ADMIN_TOKEN_SHA256: &str = "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";

/// The operator's key pin for the agent's TLS certificate: a SHA-256 SubjectPublicKeyInfo digest.
const SPKI_PIN: &str = "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";

/// One approved item digest, `sha256:` and 64 hex digits.
const ITEM_DIGEST: &str = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

struct Written {
    dir: PathBuf,
    config: PathBuf,
    data: u16,
}

/// The catalog file: two A2A entries, one entry another plane speaks. The operator states `billing-a2a` and
/// `anthropic` only.
fn catalog(port: u16) -> String {
    format!(
        r#"billing-a2a:
  protocol: a2a
  url: https://127.0.0.1:{port}/a2a
ledger-a2a:
  protocol: a2a
  url: https://127.0.0.1:{port}/a2a
anthropic:
  protocol: anthropic
  base_url: https://api.anthropic.com
"#
    )
}

/// A stamped deployment whose `agents:` section registers `billing` naming `provider` with `pin`; `tls` is the
/// operator's `providers.billing-a2a.tls` line (empty for none) and `trust` the `trust:` section appended.
fn written(tag: &str, provider: &str, pin: &str, tls: &str, trust: &str) -> Written {
    let dir = std::env::temp_dir().join(format!(
        "busbar-e2e-agents-library-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    let signing = common::chat_spend::signing_key(&dir);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    std::fs::write(
        dir.join("providers.yaml"),
        catalog(common::boot::free_port()),
    )
    .expect("write providers.yaml");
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
  billing-a2a:
    api_key: none
    allow_private: true
{tls}  anthropic:
    api_key: none
agents:
  format: 2
  agents:
    billing:
      provider: {provider}
      pin: {pin}
{trust}"#,
            signing = signing.display(),
        ),
    )
    .expect("write config.yaml");
    Written { dir, config, data }
}

/// The operator's `providers.billing-a2a.tls`, pinning the agent's key.
fn pinned() -> String {
    format!("    tls: {{ pin_spki: [\"{SPKI_PIN}\"] }}\n")
}

/// `trust.agents.billing` approving one item, with no `root` of its own.
fn trust_items() -> String {
    format!("trust:\n  agents:\n    billing:\n      items:\n        lookup: \"{ITEM_DIGEST}\"\n")
}

fn command(node: &Written) -> Command {
    let mut command = Command::new(common::boot::exe());
    command
        .env("BUSBAR_CONFIG", &node.config)
        .env_remove("BUSBAR_PROVIDERS")
        .env("RUST_LOG", "info")
        .stdin(Stdio::null());
    command
}

/// `--validate`'s exit status and everything it printed.
fn validate(node: &Written) -> (bool, String) {
    let out = command(node)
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

/// Boot: `Ok(())` once the data listener answers `/healthz` (the node is then stopped), `Err(log)` when the
/// process exits first.
fn boot(node: &Written) -> Result<(), String> {
    let log = node.dir.join("node.log");
    let out = std::fs::File::create(&log).expect("the node's log");
    let mut child = command(node)
        .stdout(out.try_clone().expect("the node's log, twice"))
        .stderr(out)
        .spawn()
        .expect("spawn busbar");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if child.try_wait().expect("try_wait").is_some() {
            return Err(std::fs::read_to_string(&log).unwrap_or_default());
        }
        if common::boot::healthz_answers(node.data) {
            child.kill().expect("stop the node");
            child.wait().expect("reap the node");
            return Ok(());
        }
        assert!(
            Instant::now() < deadline,
            "busbar neither served nor exited"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The registration states no `url`: the connection is the entry's, so `--validate` accepts it and the A2A plane
/// opens it at boot (the plane's own schema never sees `provider`, the kernel resolves it first).
#[test]
fn an_agent_naming_the_operators_a2a_entry_validates_and_boots() {
    let node = written("own", "billing-a2a", "unpinned", "", "");
    let (valid, said) = validate(&node);
    assert!(valid, "--validate: {said}");
    boot(&node).unwrap_or_else(|log| panic!("an agent naming its provider boots: {log}"));
}

#[test]
fn an_agent_naming_another_planes_entry_is_refused() {
    let node = written("cross", "anthropic", "unpinned", "", "");
    let (valid, said) = validate(&node);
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
fn an_agent_naming_an_entry_the_operator_does_not_state_is_refused() {
    let node = written("unstated", "ledger-a2a", "unpinned", "", "");
    let (valid, said) = validate(&node);
    assert!(!valid, "--validate accepted an unstated entry: {said}");
    assert!(
        said.contains("`providers.ledger-a2a`, which is not configured"),
        "--validate names the entry: {said}"
    );
}

/// `pin: cert_spki` holds the dial to the key the provider's `tls.pin_spki` states: core holds that root, so the
/// agent's item approvals are the documented form, by `--validate` and by boot.
#[test]
fn a_cert_spki_agent_rooted_by_its_providers_pin_validates_and_boots() {
    let node = written(
        "rooted",
        "billing-a2a",
        "cert_spki",
        &pinned(),
        &trust_items(),
    );
    let (valid, said) = validate(&node);
    assert!(valid, "--validate: {said}");
    boot(&node).unwrap_or_else(|log| panic!("the provider's pin roots the agent at boot: {log}"));
}

/// The same registration under a provider stating no pin has no authenticity root: its item approvals would be
/// served at whatever answers at the entry's address, so both refuse them, naming the key.
#[test]
fn a_cert_spki_agent_whose_provider_states_no_pin_approves_nothing() {
    let node = written("unrooted", "billing-a2a", "cert_spki", "", &trust_items());
    let booted = boot(&node).expect_err("an agent with no root core holds approves nothing");
    assert!(
        booted.contains("trust.agents.billing.items"),
        "boot: {booted}"
    );
    let (valid, said) = validate(&node);
    assert!(!valid, "--validate accepts what boot refuses: {said}");
    assert!(
        said.contains("trust.agents.billing.items"),
        "--validate: {said}"
    );
}
