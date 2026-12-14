// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shipped decisions catalog entries, judged by the real binary: `--validate` accepts a config
//! whose decisions models reach each shipped decisions entry, and refuses a model whose entry names
//! a word no loaded plane declares, naming the supported words.

#![cfg(unix)]
#![cfg(linked_section_decisions)]

use crate::common;

use std::path::{Path, PathBuf};
use std::process::Command;

const ENTRIES: [&str; 6] = [
    "typesafe",
    "openai-decisions",
    "liquid-decisions",
    "upstage-decisions",
    "openrouter-decisions",
    "ollama-cloud-decisions",
];

fn fixture_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "busbar-decisions-catalog-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write_config(dir: &Path, entries: &[&str]) {
    let signing_key = Command::new(common::boot::exe())
        .arg("--generate-signing-key")
        .output()
        .expect("generate a signing key");
    assert!(signing_key.status.success(), "--generate-signing-key");
    std::fs::write(dir.join("signing.key"), &signing_key.stdout).unwrap();
    let mut providers = String::new();
    let mut models = String::new();
    let mut catalog = String::new();
    let mut rates = String::new();
    for entry in entries {
        providers.push_str(&format!(
            "  {entry}:\n    api_key: {{ env: CATALOG_KEY }}\n"
        ));
        models.push_str(&format!("    m-{entry}:\n      provider: {entry}\n"));
        catalog.push_str(&format!(
            "    m-{entry}:\n      description: \"catalog entry {entry}\"\n      release_date: \"2026-11-19\"\n"
        ));
        rates.push_str(&format!(
            "    m-{entry}: {{ units: {{ decision: 1, request: 0, input_tokens: 0, output_tokens: 0 }} }}\n"
        ));
    }
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"config_version: 1
listen: "127.0.0.1:18480"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test" }}
admin_listen: "127.0.0.1:18481"
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test" }}
store: {{module: memory}}
admin_require_mtls: false
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "4606f820976e47173f48635169edd849304753124fea1ce83b559cf0163ebbb9" }}
auth:
  chain:
    - keys
  signing_key: {{ file: "{signing}" }}
  admin_auth:
    - admin-tokens
providers:
{providers}decisions:
  catalog:
{catalog}  models:
{models}  rate_card:
{rates}"#,
            signing = dir.join("signing.key").display()
        ),
    )
    .unwrap();
}

fn validate(dir: &Path) -> (i32, String, String) {
    let out = Command::new(common::boot::exe())
        .arg("--validate")
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env("BUSBAR_ADMIN_TOKEN", "decisions-catalog-admin")
        .env("CATALOG_KEY", "decisions-catalog-key")
        .output()
        .expect("run busbar --validate");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn validate_accepts_decisions_models_reaching_each_shipped_decisions_entry() {
    let dir = fixture_dir("shipped");
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../providers.yaml");
    std::fs::copy(&shipped, dir.join("providers.yaml")).expect("copy the shipped catalog");
    write_config(&dir, &ENTRIES);
    let (code, stdout, stderr) = validate(&dir);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn validate_refuses_an_entry_whose_word_no_loaded_plane_declares_naming_the_supported_words() {
    let dir = fixture_dir("unknown-word");
    std::fs::write(
        dir.join("providers.yaml"),
        "no-such-word:\n  protocol: not-a-declared-word\n  base_url: https://decisions.example.test\n  auth: bearer\n",
    )
    .unwrap();
    write_config(&dir, &["no-such-word"]);
    let (code, stdout, stderr) = validate(&dir);
    assert_ne!(code, 0, "stdout={stdout} stderr={stderr}");
    let said = format!("{stdout}{stderr}");
    assert!(said.contains("not-a-declared-word"), "{said}");
    for word in ["jev", "openai-decisions"] {
        assert!(said.contains(word), "the refusal names `{word}`: {said}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// PROM-0461c4dd505fe9a9 (product facts, Decisions: "Uses its own contract and configuration, not
/// arbitrary model inference semantics"): a decisions model may name only a provider whose protocol
/// is a decisions word. A provider speaking a model-inference protocol another plane declares (the
/// LLM plane's `openai` chat, `anthropic` messages) is refused by `--validate` for the decisions
/// section, naming the protocol and the words the decisions plane speaks (config/mod.rs, a
/// section's `known_protocols`).
#[test]
fn validate_refuses_a_decisions_model_on_a_model_inference_protocol() {
    for (protocol, base_url) in [
        ("openai", "https://api.openai.example.test/v1"),
        ("anthropic", "https://api.anthropic.example.test"),
    ] {
        let dir = fixture_dir(&format!("inference-{protocol}"));
        std::fs::write(
            dir.join("providers.yaml"),
            format!("inference:\n  protocol: {protocol}\n  base_url: {base_url}\n  auth: bearer\n"),
        )
        .unwrap();
        write_config(&dir, &["inference"]);
        let (code, stdout, stderr) = validate(&dir);
        assert_ne!(
            code, 0,
            "a decisions model on `{protocol}` is refused: stdout={stdout} stderr={stderr}"
        );
        let said = format!("{stdout}{stderr}");
        assert!(
            said.contains(&format!("protocol '{protocol}'")),
            "the refusal names the protocol `{protocol}`: {said}"
        );
        for word in ["jev", "openai-decisions"] {
            assert!(
                said.contains(word),
                "the refusal names the decisions word `{word}`: {said}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
