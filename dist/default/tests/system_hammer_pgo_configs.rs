// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RELEASE PROFILE TRAINS ON A SERVING ENGINE, NEVER ON BOOT FAILURES (card PGO-TRAINING-BROKEN).
//!
//! The release PGO/BOLT workload (`release/pgo-workload.args`) runs `tools/system-hammer --suite pgo`
//! against the instrumented binary. At dev pipeline 38850 every scenario of that suite was written in
//! the 1.5.5 grammar: the engine upgraded each in memory at boot (the profile trained the migrator),
//! refused four (BUSBAR-9007, BUSBAR-3118), and answered the rest 403 (keys minted with no grant, which
//! 1.6.0 denies by default) or 503 (no upstream). A profile trained on that is void.
//!
//! This test holds every scenario of the `pgo` suite to what the engine it trains must accept, before
//! any release builder spends an hour on it:
//!
//! 1. its `config:` is a 1.6.0 document (its first key is `config_version: 1`), so the boot runs the
//!    engine and never the 1.5.5 upgrade;
//! 2. it needs neither plugin tarballs nor docker (the suite runs on any release builder);
//! 3. every key its setup mints is granted a kind (`mint_key` with `allow:`): a key with no
//!    `allowed_*` reaches nothing, and every case it carries would be a 403;
//! 4. the real binary's `--validate` passes on it, filled the way the hammer fills it, beside its
//!    `providers.yaml`, with the hammer's environment.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

#[path = "common/boot.rs"]
mod boot;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::Engine as _;
use busbar_contract::crypto::testing::rcgen::{self, PublicKeyData as _};

/// The hammer's own directory, beside this distribution.
fn hammer() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/system-hammer")
}

/// The names of the `pgo` suite in `scenarios/suites.yaml` (a block list under `pgo:`).
fn pgo_suite() -> Vec<String> {
    let text = std::fs::read_to_string(hammer().join("scenarios/suites.yaml"))
        .expect("tools/system-hammer/scenarios/suites.yaml reads");
    let mut names = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with("pgo:") {
            inside = true;
            continue;
        }
        if !inside {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match trimmed.strip_prefix("- ") {
            Some(name) if line.starts_with(' ') => names.push(name.trim().to_owned()),
            _ => break,
        }
    }
    assert!(!names.is_empty(), "suites.yaml names a `pgo` suite");
    names
}

/// One scenario file, as far as this test reads it: its top-level block scalars and maps.
struct Scenario {
    name: String,
    text: String,
}

impl Scenario {
    fn load(name: &str) -> Scenario {
        let path = hammer().join(format!("scenarios/{name}.yaml"));
        Scenario {
            name: name.to_owned(),
            text: std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{}: {e}", path.display())),
        }
    }

    /// The lines of the top-level key `key` (two-space indented, the indentation removed), or
    /// `None` when the file has no such key.
    fn block(&self, key: &str) -> Option<Vec<String>> {
        let mut lines = self.text.lines();
        let head = format!("{key}:");
        lines.by_ref().find(|line| line.starts_with(&head))?;
        let mut out = Vec::new();
        for line in lines {
            if !line.is_empty() && !line.starts_with(' ') {
                break;
            }
            out.push(
                line.strip_prefix("  ")
                    .unwrap_or(line.trim_start())
                    .to_owned(),
            );
        }
        while out.last().is_some_and(|l| l.trim().is_empty()) {
            out.pop();
        }
        Some(out)
    }

    fn block_text(&self, key: &str) -> Option<String> {
        self.block(key).map(|lines| {
            let mut text = lines.join("\n");
            text.push('\n');
            text
        })
    }

    /// A top-level map of one-line `NAME: "value"` entries (`env:`, `files:`).
    fn map(&self, key: &str) -> Vec<(String, String)> {
        self.block(key)
            .unwrap_or_default()
            .iter()
            .filter(|line| !line.trim().is_empty() && !line.trim().starts_with('#'))
            .map(|line| {
                let (name, value) = line
                    .split_once(':')
                    .unwrap_or_else(|| panic!("{}: `{key}:` entry {line:?}", self.name));
                (name.trim().to_owned(), unquote(value.trim()))
            })
            .collect()
    }
}

fn unquote(value: &str) -> String {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(value)
        .to_owned()
}

/// Replace every `{NAME}` of `vars` in `text` (the hammer's `scenario::fill`).
fn fill(text: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = text.to_owned();
    for (name, value) in vars {
        out = out.replace(&format!("{{{name}}}"), value);
    }
    out
}

/// A placeholder `{NAME}` (upper case, digits, `_`) still in `text`.
fn unfilled(text: &str) -> Option<String> {
    text.split('{').skip(1).find_map(|rest| {
        let name = rest.split('}').next().unwrap_or("");
        (rest.contains('}')
            && !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'))
        .then(|| name.to_owned())
    })
}

fn sh(script: &str, dir: &Path) -> String {
    let out = Command::new("sh")
        .arg("-c")
        .arg(script)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("sh -c {script:?}: {e}"));
    assert!(
        out.status.success(),
        "sh -c {script:?} (openssl is needed, as the hammer's own auth scenario needs it): {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// The far ends' scenario variables (`far-ends.yaml` `vars:` entries, `NAME: "value"`).
fn far_end_vars() -> Vec<(String, String)> {
    let text =
        std::fs::read_to_string(hammer().join("far-ends.yaml")).expect("far-ends.yaml reads");
    let mut out = Vec::new();
    let mut in_vars = None;
    for line in text.lines() {
        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        if trimmed == "vars:" {
            in_vars = Some(indent);
            continue;
        }
        match in_vars {
            Some(at) if indent > at => {
                if let Some((name, value)) = trimmed.split_once(':') {
                    out.push((name.trim().to_owned(), unquote(value.trim())));
                }
            }
            _ => in_vars = None,
        }
    }
    out
}

/// The variables the hammer fills before boot, with well-formed values: real ports, a real
/// self-signed v3 CA certificate (its PEM and SPKI pin), a well-formed ed25519 card-signing key, a real
/// RSA service account.
fn vars(work: &Path, admin_token: &str) -> BTreeMap<String, String> {
    let listen = format!("127.0.0.1:{}", boot::free_port());
    let admin = format!("127.0.0.1:{}", boot::free_port());
    let mock_port = boot::free_port();
    let tls_port = boot::free_port();
    // The mock's certificate is made here, not by the host's `openssl`: a host whose `openssl` is
    // LibreSSL with no config writes a v1 certificate (no basicConstraints) and has no Ed25519, so the
    // trust anchor read as "not an X.509 v3 certificate" and the card key came out empty (pipeline 52796
    // macos-root 217198). A self-signed P-256 v3 CA for 127.0.0.1, as the hammer's own mock serves.
    let mock_key = rcgen::KeyPair::generate().expect("the mock key");
    let mut params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).expect("mock parameters");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "127.0.0.1");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let mock = params.self_signed(&mock_key).expect("the mock certificate");
    let pem = mock.pem();
    std::fs::write(work.join("mock.pem"), &pem).expect("mock.pem");
    std::fs::write(work.join("mock.key"), mock_key.serialize_pem()).expect("mock.key");
    let spki = base64::engine::general_purpose::STANDARD.encode(busbar_contract::crypto::sha256(
        &mock_key.subject_public_key_info(),
    ));
    // A well-formed Ed25519 card-signing public key (RFC 8410 SubjectPublicKeyInfo, standard base64):
    // RFC 8032 section 7.1 test 1's public key. Only its form is read here; nothing is signed.
    let signer = "MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=".to_owned();
    let rsa = sh(
        "openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 2>/dev/null",
        work,
    );
    let mut v = BTreeMap::new();
    for (name, value) in far_end_vars() {
        v.insert(name, value);
    }
    v.insert("LISTEN".into(), listen);
    v.insert("ADMIN".into(), admin);
    v.insert("MOCK".into(), format!("http://127.0.0.1:{mock_port}"));
    v.insert("MOCK_ADDR".into(), format!("127.0.0.1:{mock_port}"));
    v.insert("MOCK_TLS".into(), format!("https://127.0.0.1:{tls_port}"));
    v.insert("MOCK_SPKI".into(), format!("sha256/{spki}"));
    v.insert("MOCK_CA_PEM_JSON".into(), json_string(&pem));
    v.insert("SIGNER_KEY".into(), signer);
    v.insert("WORK".into(), work.display().to_string());
    v.insert("ADMIN_BEARER".into(), admin_token.to_owned());
    v.insert(
        "ADMIN_BEARER_SHA256".into(),
        busbar_contract::redacted::sha256_hex(admin_token.as_bytes()),
    );
    v.insert("FREE_PORT_A".into(), boot::free_port().to_string());
    v.insert("FREE_PORT_B".into(), boot::free_port().to_string());
    v.insert(
        "SA".into(),
        format!(
            "{{\"type\":\"service_account\",\"project_id\":\"hammer\",\"private_key_id\":\"hammer\",\
             \"private_key\":{},\"client_email\":\"hammer@hammer.iam.gserviceaccount.com\",\
             \"token_uri\":\"http://127.0.0.1:{mock_port}/token\"}}",
            json_string(&rsa)
        ),
    );
    v
}

fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// What is wrong with one scenario, or nothing.
fn judge(s: &Scenario) -> Vec<String> {
    let mut wrong = Vec::new();
    let Some(config) = s.block_text("config") else {
        return vec!["has no `config:`".into()];
    };
    let first = config
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'));
    if first != Some("config_version: 1") {
        wrong.push(format!(
            "its `config:` does not start with `config_version: 1` (first key {first:?}): the boot \
             upgrades it as a 1.5.5 document, so the profile trains the migrator"
        ));
    }
    for key in ["plugins", "docker"] {
        let head = format!("{key}:");
        let needs = s.text.lines().any(|l| {
            l.strip_prefix(head.as_str())
                .is_some_and(|rest| !matches!(rest.trim(), "" | "[]"))
        }) || s
            .block(key)
            .is_some_and(|b| b.iter().any(|l| !l.trim().is_empty()));
        if needs {
            wrong.push(format!(
                "needs `{key}:`, which a release builder does not have"
            ));
        }
    }
    for line in s.block("setup").unwrap_or_default() {
        if line.contains("mint_key:") && !line.contains("allow:") {
            wrong.push(format!(
                "mints a key with no grant ({}): 1.6.0 keys reach only what `allowed_*` names, so \
                 every case it carries is a 403",
                line.trim()
            ));
        }
    }

    let work = std::env::temp_dir().join(format!(
        "busbar-hammer-pgo-{}-{}",
        s.name,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).expect("the scenario's work directory");
    let token = format!("hammer-admin-validate-{}", s.name);
    let v = vars(&work, &token);
    let config = fill(&config, &v);
    let providers = fill(&s.block_text("providers").unwrap_or_default(), &v);
    for (what, text) in [("config", &config), ("providers", &providers)] {
        if let Some(name) = unfilled(text) {
            wrong.push(format!(
                "its `{what}:` uses `{{{name}}}`, which the hammer does not fill before boot"
            ));
        }
    }
    std::fs::write(work.join("config.yaml"), &config).expect("write config.yaml");
    std::fs::write(work.join("providers.yaml"), &providers).expect("write providers.yaml");
    for (rel, content) in s.map("files") {
        let path = work.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("a file's directory");
        }
        std::fs::write(&path, fill(&content, &v)).expect("write a scenario file");
    }
    let key = Command::new(boot::exe())
        .arg("--generate-signing-key")
        .stderr(Stdio::null())
        .output()
        .expect("busbar --generate-signing-key");
    std::fs::write(
        work.join("signing.key"),
        String::from_utf8_lossy(&key.stdout).trim(),
    )
    .expect("write signing.key");

    let mut command = Command::new(boot::exe());
    command
        .current_dir(&work)
        .arg("--validate")
        .arg("--providers")
        .arg(work.join("providers.yaml"))
        .env("BUSBAR_CONFIG", work.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env_remove("RUST_LOG")
        .env("HAMMER_UPSTREAM_KEY", "hammer-upstream-key")
        .env(
            "HAMMER_SIGNING_KEY",
            String::from_utf8_lossy(&key.stdout).trim(),
        )
        .stdin(Stdio::null());
    for (name, value) in s.map("env") {
        command.env(name, fill(&value, &v));
    }
    let out = command.output().expect("busbar --validate");
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success() {
        wrong.push(format!(
            "`busbar --validate` refuses it ({}):\n{printed}",
            out.status
        ));
    } else if printed.contains("predates 1.6.0") {
        wrong.push(format!(
            "`busbar --validate` upgrades it as a 1.5.5 document:\n{printed}"
        ));
    }
    let _ = std::fs::remove_dir_all(&work);
    wrong
}

#[test]
fn every_pgo_training_scenario_is_a_valid_1_6_deployment_with_granted_keys() {
    let mut failures = Vec::new();
    for name in pgo_suite() {
        let scenario = Scenario::load(&name);
        for why in judge(&scenario) {
            failures.push(format!("- {name}: {why}"));
        }
    }
    assert!(
        failures.is_empty(),
        "the release PGO training suite (tools/system-hammer --suite pgo) would train on refusals:\n{}",
        failures.join("\n")
    );
}
