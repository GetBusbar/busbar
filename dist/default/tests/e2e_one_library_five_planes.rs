// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PV-15: one `providers:` library of five entries, one per plane (llm, mcp, a2a, decisions, streaming), and one
//! registration per plane naming its entry, on the real binary. The library's entries state the connection (the
//! protocol word, the url, the credential); a registration names its entry and adds only its plane's keys.
//! This file holds the document-level cases: the whole document validates (1), a registration naming another
//! plane's entry is refused naming the entry, its protocol and both blocks (2), a registration restating the
//! connection beside `provider:` is refused (3), an entry no admitted plane declares warns when nothing
//! references it and is refused when a registration does (4), and the same five connections written inline
//! validate too (5).

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const ADMIN_TOKEN_SHA256: &str = "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";

/// The five planes' entries: (entry name, protocol word its plane declares, credential variable).
const ENTRIES: [(&str, &str, &str); 5] = [
    ("lib-llm", "openai", "KEY_LLM"),
    ("lib-mcp", "mcp", "KEY_MCP"),
    ("lib-a2a", "a2a", "KEY_A2A"),
    ("lib-decisions", "jev", "KEY_DECISIONS"),
    ("lib-streaming", "openai_realtime", "KEY_STREAMING"),
];

/// How one case differs from the plain document.
#[derive(Default)]
struct Variant {
    /// The `provider:` the `tools:` server names (the library's own `lib-mcp` when empty).
    tools_provider: &'static str,
    /// One more library entry (its YAML under `providers.yaml`) and its credential line in config.yaml.
    extra_entry: Option<(&'static str, &'static str)>,
    /// Write the five connections inline, with no `providers:` library.
    inline: bool,
}

/// One deployment's directory, with each plane's mock URL standing for a local TLS endpoint.
fn written(tag: &str, variant: &Variant) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-e2e-one-library-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    let signing = common::chat_spend::signing_key(&dir);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let url = || format!("https://127.0.0.1:{}", common::boot::free_port());
    let tools_provider = if variant.tools_provider.is_empty() {
        "lib-mcp"
    } else {
        variant.tools_provider
    };

    let mut catalog = String::new();
    let mut credentials = String::new();
    for (name, protocol, variable) in ENTRIES {
        catalog.push_str(&format!(
            "{name}:\n  protocol: {protocol}\n  base_url: \"{}\"\n",
            url()
        ));
        credentials.push_str(&format!(
            "  {name}:\n    api_key: {{ env: {variable} }}\n    auth: bearer\n"
        ));
    }
    if let Some((entry, credential)) = variant.extra_entry {
        catalog.push_str(entry);
        credentials.push_str(credential);
    }
    std::fs::write(dir.join("providers.yaml"), &catalog).expect("write providers.yaml");

    // Each plane's connection, written inline or named from the library.
    let connection = |name: &str, protocol: &str, variable: &str, field: &str| -> String {
        if variant.inline {
            format!(
                "{field}protocol: {protocol}\n{field}base_url: \"{}\"\n{field}api_key: {{ env: {variable} }}\n{field}auth: bearer\n",
                url()
            )
        } else {
            format!("{field}provider: {name}\n")
        }
    };
    let (llm, mcp, a2a, decisions, streaming) = (
        connection("lib-llm", "openai", "KEY_LLM", "      "),
        if variant.inline {
            connection("lib-mcp", "mcp", "KEY_MCP", "      ")
        } else {
            format!("      provider: {tools_provider}\n")
        },
        connection("lib-a2a", "a2a", "KEY_A2A", "      "),
        connection("lib-decisions", "jev", "KEY_DECISIONS", "      "),
        connection(
            "lib-streaming",
            "openai_realtime",
            "KEY_STREAMING",
            "      ",
        ),
    );
    let library = if variant.inline {
        String::new()
    } else {
        format!("providers:\n{credentials}")
    };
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
{library}pools:
  models:
    llm-model:
{llm}  pool:
    members:
      - {{ model: llm-model }}
tools:
  format: 2
  servers:
    learn:
{mcp}      core_upstream: true
      pin:
        mechanism: unpinned
agents:
  format: 2
  agents:
    helper:
{a2a}      allow_private: true
      pin: jws_issuer_key
decisions:
  catalog:
    jev-1:
      description: "one-library fixture decision model"
      release_date: "2026-11-09"
  models:
    jev-1:
{decisions}  rate_card:
    jev-1: {{ units: {{ decision: 1, request: 0, input_tokens: 0, output_tokens: 0 }} }}
streams:
  models:
    stream-model:
{streaming}  session:
    model: stream-model
  context_window_tokens: 16384
"#,
            signing = signing.display(),
        ),
    )
    .expect("write config.yaml");
    config
}

/// `--validate`'s exit status and everything it printed.
fn validate(config: &Path) -> (bool, String) {
    let mut command = Command::new(common::boot::exe());
    command
        .env("BUSBAR_CONFIG", config)
        .env_remove("BUSBAR_PROVIDERS")
        .stdin(Stdio::null())
        .arg("--validate");
    for (_, _, variable) in ENTRIES {
        command.env(variable, "credential-of-its-own-entry");
    }
    let out = command.output().expect("run --validate");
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
fn a_library_of_five_entries_with_one_registration_per_plane_validates() {
    let (valid, said) = validate(&written("plain", &Variant::default()));
    assert!(valid, "--validate: {said}");
}

#[test]
fn a_registration_naming_another_planes_entry_is_refused_naming_both_blocks() {
    let (valid, said) = validate(&written(
        "cross",
        &Variant {
            tools_provider: "lib-decisions",
            ..Variant::default()
        },
    ));
    assert!(
        !valid,
        "--validate accepted a cross-plane reference: {said}"
    );
    for needle in [
        "`providers.lib-decisions`",
        "speaks protocol `jev`",
        "tools",
        "decisions",
    ] {
        assert!(said.contains(needle), "--validate names {needle}: {said}");
    }
}

#[test]
fn a_registration_restating_the_connection_beside_provider_is_refused() {
    for restated in [
        "      base_url: \"https://127.0.0.1:9\"\n",
        "      protocol: mcp\n",
    ] {
        // The restated key is written inside the server by hand, beside `provider:`.
        let config = written("restate", &Variant::default());
        let text = std::fs::read_to_string(&config).expect("read config.yaml");
        let text = text.replacen(
            "      provider: lib-mcp\n",
            &format!("      provider: lib-mcp\n{restated}"),
            1,
        );
        std::fs::write(&config, text).expect("rewrite config.yaml");
        let (valid, said) = validate(&config);
        assert!(!valid, "--validate accepted a restated connection: {said}");
        assert!(
            said.contains("states the connection"),
            "--validate says the entry states the connection: {said}"
        );
    }
}

/// An entry whose protocol no admitted plane declares.
const ORPHAN: (&str, &str) = (
    "lib-orphan:\n  protocol: nobody-speaks-this\n  base_url: \"https://127.0.0.1:9\"\n",
    "  lib-orphan:\n    api_key: none\n",
);

#[test]
fn an_entry_no_admitted_plane_declares_warns_when_unreferenced() {
    let (valid, said) = validate(&written(
        "orphan-inert",
        &Variant {
            extra_entry: Some(ORPHAN),
            ..Variant::default()
        },
    ));
    assert!(valid, "--validate: {said}");
    assert_eq!(
        said.matches("which no admitted plane declares; it is inert")
            .count(),
        1,
        "one warning naming the entry: {said}"
    );
    assert!(
        said.contains("providers.lib-orphan"),
        "names the entry: {said}"
    );
}

#[test]
fn an_entry_no_admitted_plane_declares_is_refused_when_a_registration_names_it() {
    let (valid, said) = validate(&written(
        "orphan-named",
        &Variant {
            tools_provider: "lib-orphan",
            extra_entry: Some(ORPHAN),
            ..Variant::default()
        },
    ));
    assert!(
        !valid,
        "--validate accepted a reference to an orphan: {said}"
    );
    assert!(
        said.contains("which no admitted plane declares"),
        "--validate names the cause: {said}"
    );
    assert!(
        said.contains("lib-orphan"),
        "--validate names the entry: {said}"
    );
}

#[test]
fn the_same_five_connections_written_inline_validate_without_a_library() {
    let (valid, said) = validate(&written(
        "inline",
        &Variant {
            inline: true,
            ..Variant::default()
        },
    ));
    assert!(valid, "--validate: {said}");
}
