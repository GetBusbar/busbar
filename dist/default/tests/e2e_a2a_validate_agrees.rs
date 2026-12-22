// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `--validate` and boot accept the same A2A registrations, on the real binary (CONF-A2A, A2T-APPROVAL).
//!
//! A format-2 `agents:` section carries the pin mechanism word only; the operator's out-of-band root lives in
//! core's `trust.<section key>.<agent>.root` (docs/configuration.md `trust`). The inline
//! `pin: {mechanism, key}` in a format-2 section is refused by the plane at boot (BUSBAR-9007 "unknown variant
//! `key`"), and `--validate` used to print `ok: config valid` for it. Each document here is judged by both, and
//! both must give the same answer.

#![cfg(unix)]
#![cfg(linked_section_agents)]

use crate::common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// An Ed25519 SubjectPublicKeyInfo, standard base64: public material an operator pins.
const ISSUER_KEY: &str = "MCowBQYDK2VwAyEAwaeFsg2AcaNLErUxrLhnt8SnYLoWai+5JzdzFCWRelI=";
const ADMIN_TOKEN_SHA256: &str = "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";

struct Written {
    dir: PathBuf,
    config: PathBuf,
    data: u16,
}

/// A stamped deployment with `sections` appended, written to its own directory.
fn written(tag: &str, sections: &str) -> Written {
    let dir = std::env::temp_dir().join(format!(
        "busbar-e2e-a2a-validate-{tag}-{}-{}",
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
    Written { dir, config, data }
}

fn command(config: &Path) -> Command {
    let mut command = Command::new(common::boot::exe());
    command
        .env("BUSBAR_CONFIG", config)
        .env_remove("BUSBAR_PROVIDERS")
        .env("RUST_LOG", "info")
        .stdin(Stdio::null());
    command
}

/// `--validate`'s exit status and everything it printed.
fn validate(node: &Written) -> (bool, String) {
    let out = command(&node.config)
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
    let mut child = command(&node.config)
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

/// The `agents:` section registering `billing` with `pin` as written.
fn agents(pin: &str) -> String {
    format!(
        "agents:\n  format: 2\n  agents:\n    billing:\n      url: \"http://127.0.0.1:{port}/a2a\"\n      \
         allow_private: true\n      pin: {pin}\n",
        port = common::boot::free_port(),
    )
}

fn trust(agent: &str) -> String {
    format!(
        "trust:\n  agents:\n    {agent}:\n      root: {{ mechanism: jws_issuer_key, key: \"{ISSUER_KEY}\" }}\n"
    )
}

#[test]
fn an_inline_pin_key_in_a_format_2_section_is_refused_by_validate_as_by_boot() {
    let node = written(
        "inline",
        &agents(&format!(
            "{{ mechanism: jws_issuer_key, key: \"{ISSUER_KEY}\" }}"
        )),
    );
    let booted = boot(&node).expect_err("the plane refuses the inline key at boot");
    assert!(
        booted.contains("the a2a plane's settings:")
            && booted.contains("JSON value does not match the expected type"),
        "boot: {booted}"
    );
    let (valid, said) = validate(&node);
    assert!(
        !valid,
        "--validate accepts what boot refuses: {said}\nboot: {booted}"
    );
    assert!(
        said.contains("the a2a plane's settings:")
            && said.contains("JSON value does not match the expected type"),
        "--validate names the plane's own refusal: {said}"
    );
}

#[test]
fn the_documented_form_validates_and_boots() {
    let node = written(
        "documented",
        &format!("{}{}", agents("jws_issuer_key"), trust("billing")),
    );
    let (valid, said) = validate(&node);
    assert!(valid, "--validate: {said}");
    boot(&node).unwrap_or_else(|log| panic!("the documented form boots: {log}"));
}

#[test]
fn an_approval_for_an_agent_the_section_does_not_register_is_refused_by_both() {
    let node = written(
        "stray",
        &format!("{}{}", agents("jws_issuer_key"), trust("ledger")),
    );
    let booted = boot(&node).expect_err("an approval never stands for an agent that is not there");
    assert!(booted.contains("trust.agents.ledger"), "boot: {booted}");
    let (valid, said) = validate(&node);
    assert!(!valid, "--validate accepts what boot refuses: {said}");
    assert!(said.contains("trust.agents.ledger"), "--validate: {said}");
}

/// One approved item digest, `sha256:` and 64 hex digits.
const ITEM_DIGEST: &str = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

/// `trust.agents.billing` approving one item, with `root` written before it when given.
fn trust_items(root: &str) -> String {
    format!(
        "trust:\n  agents:\n    billing:\n{root}      items:\n        lookup: \"{ITEM_DIGEST}\"\n"
    )
}

/// An unpinned registration has no authenticity root, so it approves nothing (docs/admin-api.md: "registrable,
/// inspectable, never approvable"). Item approvals written for it in core's `trust:` would be served at whatever
/// answers at its URL; both `--validate` and boot refuse them, naming the key.
#[test]
fn trust_items_for_an_unpinned_agent_are_refused_by_validate_and_by_boot() {
    let node = written(
        "unpinned-items",
        &format!("{}{}", agents("unpinned"), trust_items("")),
    );
    let booted = boot(&node).expect_err("an unpinned registration's item approvals never serve");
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

/// The same item approvals under the operator's authenticity root are the documented form.
#[test]
fn trust_items_under_a_root_validate_and_boot() {
    let node = written(
        "rooted-items",
        &format!(
            "{}{}",
            agents("jws_issuer_key"),
            trust_items(&format!(
                "      root: {{ mechanism: jws_issuer_key, key: \"{ISSUER_KEY}\" }}\n"
            ))
        ),
    );
    let (valid, said) = validate(&node);
    assert!(valid, "--validate: {said}");
    boot(&node).unwrap_or_else(|log| panic!("rooted item approvals boot: {log}"));
}

/// CHANGELOG 1.6.0 (`agents.push.ca`): a `ca` that is not a usable PEM certificate is refused,
/// by `--validate` as by boot.
#[test]
fn a_push_ca_that_is_not_a_usable_pem_certificate_is_refused_by_validate_and_by_boot() {
    let section = format!(
        "{}  push:\n    ca: \"not a pem certificate\"\n",
        agents("jws_issuer_key")
    );
    let node = written("push-ca", &format!("{section}{}", trust("billing")));
    let booted = boot(&node).expect_err("an unusable push CA is refused at boot");
    let (valid, said) = validate(&node);
    assert!(
        !valid,
        "--validate accepts what boot refuses: {said}\nboot: {booted}"
    );
    assert!(said.contains("ca"), "--validate names the key: {said}");
}
