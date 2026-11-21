// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! UPG-FIXTURE-CASES (audit P2-C3). Fixtures of this suite were rewritten from the 1.5.5 shape to
//! the 1.6 shape after 1.6 refused them: the rewrite hid a refusal of a document an operator really
//! holds. Each case below boots the ORIGINAL 1.5.5 document, as the fixture first stated it (no
//! `config_version`, the MCP plane's resource under `mcp:`, its registrations under a top-level
//! `tools:`), through the first boot's upgrade and serves from it. A refusal is a product fault,
//! fixed in `busbar-migrate`, never in the fixture.
//!
//! | rewritten fixture | the case that boots its original |
//! |---|---|
//! | the `mcp:` config (`mcp_stdio_serve`, `anonymous_profile`) | `a_1_5_5_mcp_block_boots_migrated_and_its_endpoint_serves` |
//! | the `tools:` registration shape (`stdio_budget_servers.yaml`) | `a_1_5_5_tools_registration_boots_migrated_and_is_kept` |
//! | the top-level `tools:` beside `mcp:` (`mcp_sections`) | `a_1_5_5_mcp_block_and_tools_registration_boot_migrated_together` |
//! | the FIPS boot-smoke config (busbar-release `ci/build.yml`, DECISIONS-LOG L1060) | `a_1_5_5_boot_smoke_config_boots_migrated_and_serves_healthz` |
//! | the smoke's `--providers` flag (1.5.5 had none; refused by design, §A3 1) | `an_unstamped_document_with_providers_flag_is_refused_and_left_untouched` |

#![cfg(unix)]
#![cfg(all(linked_section_pools, linked_section_tools))]

mod common;
mod e2e_support;

use std::path::PathBuf;

use busbar_contract::json::{self, JsonValueTrait as _};
use busbar_contract::yaml::prelude::{Value, ValueExt as _};
use e2e_support::send;

fn workdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-upgrade-1-5-5-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// The resource the MCP plane serves and every credential for it is bound to.
fn canonical(data: u16) -> String {
    format!("http://127.0.0.1:{data}/mcp")
}

/// The `mcp:` block as the 1.5.5 fixture wrote it.
fn mcp_block(data: u16) -> String {
    format!(
        "mcp:\n  canonical_uri: \"{}\"\n  authorization_servers: [\"https://login.example.com\"]\n",
        canonical(data)
    )
}

/// The `tools:` registration as the 1.5.5 fixture wrote it: a plaintext loopback upstream the
/// operator reaches deliberately, its pin, and one prompt the operator wrote.
const TOOLS_BLOCK: &str = r#"tools:
  ws:
    url: "http://127.0.0.1:9/mcp"
    allow_private: true
    pin: { mechanism: cert_spki, key: "sha256/UNUSED=" }
    prompts_allow:
      greet:
        description: "a greeting"
        template: "Hello from the operator."
"#;

/// A 1.5.5 document (no `config_version`): the operator token by reference, one provider and its
/// model at the root, then `plane` (the MCP sections).
fn config_1_5_5(data: u16, admin: u16, signing: &str, plane: &str) -> String {
    format!(
        "listen: \"127.0.0.1:{data}\"
admin_listen: \"127.0.0.1:{admin}\"
listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}
admin_require_mtls: false
store: {{ module: memory }}
identity-providers:
  admin-tokens:
    module: admin-tokens
    token: {{ env: BUSBAR_ADMIN_TOKEN }}
auth:
  chain: [keys]
  signing_key: {{ file: \"{signing}\" }}
  admin_auth: [admin-tokens]
providers:
  mock:
    api_key: none
models:
  test-model:
    provider: mock
{plane}"
    )
}

/// Boots `plane` as a 1.5.5 document and returns the node, the migrated document and the
/// directory. A refusal at boot fails the case with the node's log: that is the product fault.
fn boot(tag: &str, plane: impl Fn(u16) -> String) -> (common::chat_spend::Gateway, Value, PathBuf) {
    let dir = workdir(tag);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        config_1_5_5(data, admin, &signing.display().to_string(), &plane(data)),
    )
    .expect("write config.yaml");
    let providers = dir.join("providers.yaml");
    std::fs::write(
        &providers,
        "mock:\n  protocol: openai\n  base_url: \"http://127.0.0.1:9\"\n  error_map: {}\n",
    )
    .expect("write providers.yaml");
    let mut gateway = common::chat_spend::Gateway::spawn(
        &dir,
        &config,
        &providers,
        data,
        admin,
        &[("RUST_LOG", "info")],
    );
    gateway
        .ready()
        .unwrap_or_else(|log| panic!("the 1.5.5 document `{tag}` boots migrated; log:\n{log}"));
    let migrated = std::fs::read_to_string(&config).expect("config.yaml");
    let doc: Value = busbar_contract::yaml::from_str(&migrated).expect("the migrated YAML");
    assert!(
        doc.get("config_version").is_some(),
        "the first boot stamped the migrated document:\n{migrated}"
    );
    (gateway, doc, dir)
}

/// A key minted for `audience`, granting every tool server.
fn mint_for(gateway: &common::chat_spend::Gateway, audience: &str) -> String {
    let (status, minted) = gateway.admin(
        "POST",
        "/api/v1/admin/keys",
        Some(&format!(
            r#"{{"name":"upgrade-mcp","audience":"{audience}","allowed_tools":["*"]}}"#
        )),
    );
    assert!(status < 300, "mint a key: {status} {minted}");
    json::parse_value(minted.as_bytes()).expect("the minted key is JSON")["token"]
        .as_str()
        .unwrap_or_else(|| panic!("the admin API mints a key: {minted}"))
        .to_owned()
}

/// One MCP `initialize` at `/mcp` under `token`: the answer's status and session id.
fn initialize(data: u16, token: &str) -> (u16, Option<String>, String) {
    let authorization = e2e_support::bearer(token);
    let reply = send(
        data,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("Authorization", authorization.as_str()),
        ],
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"upgrade-1-5-5","version":"1"}}}"#,
    );
    (
        reply.status,
        reply.header("mcp-session-id").map(str::to_owned),
        reply.text(),
    )
}

/// The 1.5.5 `mcp:` block, alone: the migrated node serves the MCP endpoint at the canonical
/// resource, and the document no longer carries a top-level `mcp:` 1.6.0 does not read.
#[test]
fn a_1_5_5_mcp_block_boots_migrated_and_its_endpoint_serves() {
    let (gateway, doc, dir) = boot("mcp-block", mcp_block);
    let token = mint_for(&gateway, &canonical(gateway.data));
    let (status, session, text) = initialize(gateway.data, &token);
    assert_eq!(
        (status, session.is_some()),
        (200, true),
        "the migrated node serves `initialize` and issues a session: {text}\nlog:\n{}",
        gateway.log()
    );
    assert!(
        doc.get("mcp").is_none(),
        "the `mcp:` block moved into the plane's own section: {doc:?}"
    );
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The 1.5.5 `tools:` registration, alone (the shape `stdio_budget_servers.yaml` first stated):
/// the document boots migrated and keeps the operator's registration and prompt; the plaintext
/// private upstream it names is not dialled at boot, and the node serves.
#[test]
fn a_1_5_5_tools_registration_boots_migrated_and_is_kept() {
    let (gateway, doc, dir) = boot("tools-registration", |_| TOOLS_BLOCK.to_owned());
    let migrated = format!("{doc:?}");
    assert!(
        migrated.contains("greet") && migrated.contains("ws"),
        "the registration `ws` and its prompt `greet` are kept: {migrated}"
    );
    assert!(
        common::boot::healthz_answers(gateway.data),
        "the migrated node serves; log:\n{}",
        gateway.log()
    );
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Both 1.5.5 sections together, as the battery's own fixture wrote them (`mcp:` for the resource,
/// the top-level `tools:` for the registrations): one migrated plane section that serves the
/// endpoint and keeps the registration.
#[test]
fn a_1_5_5_mcp_block_and_tools_registration_boot_migrated_together() {
    let (gateway, doc, dir) = boot("mcp-and-tools", |data| {
        format!("{}{TOOLS_BLOCK}", mcp_block(data))
    });
    let token = mint_for(&gateway, &canonical(gateway.data));
    let (status, session, text) = initialize(gateway.data, &token);
    assert_eq!(
        (status, session.is_some()),
        (200, true),
        "the migrated node serves `initialize`: {text}\nlog:\n{}",
        gateway.log()
    );
    let migrated = format!("{doc:?}");
    assert!(
        migrated.contains("greet") && migrated.contains("ws") && doc.get("mcp").is_none(),
        "one plane section, the registration kept, no top-level `mcp:`: {migrated}"
    );
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The boot smoke's config as the 1.5.5 smoke wrote it: no `config_version`, the operator token's
/// hash from the environment, the empty providers catalog `{}` beside it.
fn smoke_config_1_5_5(dir: &std::path::Path, data: u16, admin: u16) -> PathBuf {
    let signing = common::chat_spend::signing_key(dir);
    std::fs::write(dir.join("providers.yaml"), "{}\n").expect("write providers.yaml");
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "listen: \"127.0.0.1:{data}\"
listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback boot smoke\" }}
admin_listen: \"127.0.0.1:{admin}\"
admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback boot smoke\" }}
store: {{ module: memory }}
identity-providers:
  admin-tokens: {{ module: admin-tokens, settings: {{ sha256: \"${{BUSBAR_ADMIN_TOKEN_SHA256}}\" }} }}
auth:
  chain: [keys]
  signing_key: {{ file: \"{}\" }}
  admin_auth: [admin-tokens]
",
            signing.display()
        ),
    )
    .expect("write config.yaml");
    config
}

const SMOKE_TOKEN_SHA256: &str = "b387a02d0dd7775ab8eb2746fb8fef4e062f958417c0b32fc18dbd84ee370723";

/// The FIPS boot smoke's 1.5.5 document, started the way 1.5.5 started it (no `--providers`: 1.5.5
/// had no such flag): it boots migrated, answers `/healthz`, and is stamped.
#[test]
fn a_1_5_5_boot_smoke_config_boots_migrated_and_serves_healthz() {
    let dir = workdir("smoke");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let config = smoke_config_1_5_5(&dir, data, admin);
    let log = dir.join("gateway.log");
    let out = std::fs::File::create(&log).expect("log file");
    let child = std::process::Command::new(common::boot::exe())
        .arg("-c")
        .arg(&config)
        .env_remove("BUSBAR_PROVIDERS")
        .env("BUSBAR_ADMIN_TOKEN_SHA256", SMOKE_TOKEN_SHA256)
        .stdin(std::process::Stdio::null())
        .stdout(out.try_clone().expect("log handle"))
        .stderr(out)
        .spawn()
        .expect("spawn busbar");
    let mut node = common::chat_spend::Gateway {
        child,
        log,
        data,
        admin,
    };
    node.ready()
        .unwrap_or_else(|log| panic!("the 1.5.5 smoke document boots migrated; log:\n{log}"));
    let migrated = std::fs::read_to_string(&config).expect("config.yaml");
    assert!(
        migrated.contains("config_version"),
        "the first boot stamped the migrated smoke document:\n{migrated}"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--providers` on an unstamped document is refused with the upgrade's own text (1.5.5 had no
/// such flag, so no 1.5.5 document is started with it) and nothing is written: the document stays
/// byte-identical.
#[test]
fn an_unstamped_document_with_providers_flag_is_refused_and_left_untouched() {
    let dir = workdir("smoke-providers");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let config = smoke_config_1_5_5(&dir, data, admin);
    let before = std::fs::read(&config).expect("config.yaml");
    let out = std::process::Command::new(common::boot::exe())
        .arg("-c")
        .arg(&config)
        .arg("--providers")
        .arg(dir.join("providers.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env("BUSBAR_ADMIN_TOKEN_SHA256", SMOKE_TOKEN_SHA256)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run busbar");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "the refusal exits non-zero:\n{log}");
    assert!(
        log.contains("1.5.5 had no --providers flag"),
        "the refusal names its cause:\n{log}"
    );
    assert_eq!(
        std::fs::read(&config).expect("config.yaml"),
        before,
        "a refused upgrade writes nothing"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
