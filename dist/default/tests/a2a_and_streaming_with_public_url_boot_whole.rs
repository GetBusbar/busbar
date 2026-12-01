// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Designer 2A-move E6 (the kept gate test, e094070004's case in the row-17 form): a deployment that states
//! core's top-level `public_url` and names its connections from the `providers:` library boots whole on the
//! real binary with the default distribution's A2A plane (`agents:`), with its streaming plane (`streams:`),
//! and with both. Core writes `public_url` at each plane's D_PUBLIC_URL_PATH and the plane's settled answer
//! echoes it; that position is never a declared `fetch` endpoint (admission refuses one that overlaps it), so
//! the settle check never judges the echo and no node exits with BUSBAR-6020.

#![cfg(unix)]
#![cfg(all(linked_section_agents, linked_section_streams))]

use crate::common;

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const ADMIN_TOKEN_SHA256: &str = "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";

/// The credential variable the streaming entry's `api_key` names.
const STREAM_KEY: &str = "E6_STREAM_KEY";

struct Written {
    dir: PathBuf,
    config: PathBuf,
    data: u16,
}

/// The default export instance as the default distribution writes it (busbar-migrate former_builtins.rs, the
/// 1.6.0 upgrade of a 1.5.5 `metrics` exporter; docs/migration-1.6.md, docs/configuration.md#export): the
/// `prometheus` word, which the default build links no export plugin for (dist/default/Cargo.toml
/// `installed-exporters`), kept as written with its reasoned `uninstalled` acceptance, so the node boots and
/// skips the instance with one warning.
const EXPORT: &str = "export:\n  metrics:\n    module: prometheus\n    settings: { buffer_seconds: 60 }\n    \
                      uninstalled: { accept: skip, reason: \"prometheus was built in; install busbar-export-prometheus\" }\n";

/// The warning the boot gives the skipped default export instance (config/mod.rs `resolve_export_in`).
const EXPORT_SKIPPED: &str = "export.metrics: no installed export plugin answers to";

/// A stamped deployment stating `public_url`, a library of one A2A entry and one realtime entry, and the
/// plane sections `agents`, `streams` and `export` ask for.
fn written(tag: &str, agents: bool, streams: bool, export: bool) -> Written {
    let dir = std::env::temp_dir().join(format!(
        "busbar-e6-public-url-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    let signing = common::chat_spend::signing_key(&dir);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let (a2a_port, rt_port) = (common::boot::free_port(), common::boot::free_port());
    std::fs::write(
        dir.join("providers.yaml"),
        format!(
            "lib-a2a:\n  protocol: a2a\n  url: https://127.0.0.1:{a2a_port}/a2a\n\
             lib-streaming:\n  protocol: openai_realtime\n  base_url: \"https://127.0.0.1:{rt_port}\"\n"
        ),
    )
    .expect("write providers.yaml");
    let mut sections = String::new();
    if agents {
        sections.push_str(
            "agents:\n  format: 2\n  agents:\n    helper:\n      provider: lib-a2a\n      pin: unpinned\n",
        );
    }
    if streams {
        sections.push_str(
            "streams:\n  models:\n    stream-model:\n      provider: lib-streaming\n  session:\n    \
             model: stream-model\n  context_window_tokens: 16384\n",
        );
    }
    if export {
        sections.push_str(EXPORT);
    }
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
  lib-a2a:
    api_key: none
    allow_private: true
  lib-streaming:
    api_key: {{ env: {STREAM_KEY} }}
    auth: bearer
    allow_private: true
{sections}"#,
            signing = signing.display(),
        ),
    )
    .expect("write config.yaml");
    Written { dir, config, data }
}

/// Boot: `Ok(log)` once the data listener answers `/healthz` (the node is then stopped), `Err(log)` when the
/// process exits first.
fn boot(node: &Written) -> Result<String, String> {
    let log = node.dir.join("node.log");
    let out = std::fs::File::create(&log).expect("the node's log");
    let mut child = Command::new(common::boot::exe())
        .env("BUSBAR_CONFIG", &node.config)
        .env_remove("BUSBAR_PROVIDERS")
        .env(STREAM_KEY, "e6-stream-credential")
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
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
            let log = std::fs::read_to_string(&log).unwrap_or_default();
            assert!(
                !log.contains("BUSBAR-6020"),
                "a served node logged 6020: {log}"
            );
            return Ok(log);
        }
        assert!(
            Instant::now() < deadline,
            "busbar neither served nor exited"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_library_config_with_agents_a2a_and_public_url_boots_whole() {
    let node = written("a2a", true, false, false);
    boot(&node).unwrap_or_else(|log| panic!("agents.a2a with public_url boots: {log}"));
}

#[test]
fn the_library_config_with_streaming_and_public_url_boots_whole() {
    let node = written("streaming", false, true, false);
    boot(&node).unwrap_or_else(|log| panic!("streams with public_url boots: {log}"));
}

#[test]
fn the_library_config_with_agents_a2a_and_streaming_and_public_url_boots_whole() {
    let node = written("both", true, true, false);
    boot(&node).unwrap_or_else(|log| panic!("agents.a2a and streams with public_url boot: {log}"));
}

/// Reviewer 2A-move 22:01 (on JOIN-RESIT 7c96701807): the default boot test includes a default export
/// instance. One node boots the default A2A plane, its streaming plane and the default export instance and
/// serves; the export instance is read and skipped with its warning, never refused (BUSBAR-3131).
#[test]
fn the_library_config_with_agents_a2a_streaming_and_a_default_export_instance_boots_whole() {
    let node = written("export", true, true, true);
    let log = boot(&node).unwrap_or_else(|log| {
        panic!("agents.a2a, streams and the default export instance with public_url boot: {log}")
    });
    assert!(
        !log.contains("BUSBAR-3131"),
        "the default export instance is not refused: {log}"
    );
    assert!(
        log.contains(EXPORT_SKIPPED),
        "the default export instance is read and skipped with its warning: {log}"
    );
}
