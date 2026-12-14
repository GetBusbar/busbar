// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SEC-01, config time, on the real binary: `upstream_credentials: passthrough` forwards the caller's credential
//! to the member's upstream, which only a plane whose provider catalog serves its members admits (its callers may
//! bring that upstream's own key: the models plane's BYOK). On every other plane the caller's credential is a
//! Busbar credential, so core refuses the word on each registration and on the section default, at `--validate`,
//! at boot and on an admin config apply, with one diagnostic naming the place and the remedy
//! (crates/busbar-kernel/src/config/mod.rs, resolve). The a2a registration and section default at `--validate`
//! are dist/default/tests/a2a_passthrough_refused_at_boot.rs. Every case runs its control (`own`) first, so a
//! broken fixture fails the control, never as a false refusal.

#![cfg(unix)]
#![cfg(all(linked_section_pools, linked_section_tools, linked_section_agents))]

use crate::common;
use crate::e2e_support;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use busbar_contract::json::{self, JsonValueTrait as _};
use e2e_support::{bearer, send, Deployment, Node, Reply, ADMIN_TOKEN};

/// The remedy every refusal states.
const REMEDY: &str =
    "would send the caller's credential to this plane's upstream; this plane does not take a \
                      caller's own upstream key. Use `own` (Busbar's credential)";

/// An Ed25519 SubjectPublicKeyInfo, standard base64: public material an operator pins.
const ISSUER_KEY: &str = "MCowBQYDK2VwAyEAwaeFsg2AcaNLErUxrLhnt8SnYLoWai+5JzdzFCWRelI=";

/// The registered agent.
const AGENT: &str = "billing";

/// `--validate`'s exit status and everything it printed, for the deployment in `dir`.
fn validate_in(dir: &Path) -> (bool, String) {
    let out = Command::new(common::boot::exe())
        .arg("--validate")
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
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

/// A fresh directory for one case.
fn scratch(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-sec01-cfg-{tag}-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("the case's directory");
    dir
}

/// The `tools:` deployment of e2e_tools_implicit_upstream.rs (one server naming the operator's MCP entry), with
/// `section_line` at the section's top and `server_line` in the server's registration. `upstream_credentials` is a
/// connection key, and a registration naming `provider:` adds only its plane's keys (the catalog entry states the
/// connection), so a server that states its own mode (`server_line` not empty) writes the same connection inline
/// (`url:`) instead: the control is then a config core accepts, and only the mode is judged.
fn tools_validate(tag: &str, section_line: &str, server_line: &str) -> (bool, String) {
    let connection = if server_line.is_empty() {
        "      provider: microsoft-learn-mcp\n"
    } else {
        "      url: https://learn.microsoft.com/api/mcp\n"
    };
    const ADMIN_TOKEN_SHA256: &str =
        "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";
    let dir = scratch(tag);
    let signing = common::chat_spend::signing_key(&dir);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    std::fs::write(
        dir.join("providers.yaml"),
        "microsoft-learn-mcp:\n  protocol: mcp\n  url: https://learn.microsoft.com/api/mcp\n",
    )
    .expect("write providers.yaml");
    std::fs::write(
        dir.join("config.yaml"),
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
tools:
  format: 2
{section_line}  servers:
    learn:
{connection}      pin:
        mechanism: unpinned
{server_line}"#,
            signing = signing.display(),
        ),
    )
    .expect("write config.yaml");
    let judged = validate_in(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    judged
}

#[test]
fn a_tools_server_registration_passthrough_is_refused_at_validate() {
    let (valid, said) = tools_validate("tools-reg-own", "", "      upstream_credentials: own\n");
    assert!(valid, "the control (`own`) validates: {said}");

    let (valid, said) = tools_validate(
        "tools-reg-passthrough",
        "",
        "      upstream_credentials: passthrough\n",
    );
    assert!(
        !valid,
        "a tools server forwarding the caller's busbar credential validates: {said}"
    );
    assert!(
        said.contains("learn.upstream_credentials: passthrough`") && said.contains(REMEDY),
        "the refusal names the registration and the remedy: {said}"
    );
    assert!(
        said.contains("`tools."),
        "the refusal names the section: {said}"
    );
}

#[test]
fn a_tools_section_default_passthrough_is_refused_at_validate() {
    let (valid, said) = tools_validate("tools-sec-own", "  upstream_credentials: own\n", "");
    assert!(valid, "the control (`own`) validates: {said}");

    let (valid, said) = tools_validate(
        "tools-sec-passthrough",
        "  upstream_credentials: passthrough\n",
        "",
    );
    assert!(
        !valid,
        "a tools section default forwarding the caller's busbar credential validates: {said}"
    );
    assert!(
        said.contains("`tools.upstream_credentials: passthrough`") && said.contains(REMEDY),
        "the refusal names `tools.upstream_credentials`, the word and the remedy: {said}"
    );
}

/// The models plane's `pools:` block over one keyless model, its section default `section` and its pool's own
/// mode `pool`.
fn pools_deployment(tag: &str, section: &str, pool: &str) -> Deployment {
    Deployment::new(tag)
        .keyless_provider("byok", "openai", "http://127.0.0.1:9")
        .section(&format!(
            "pools:\n  upstream_credentials: {section}\n  models:\n    m:\n      provider: byok\n  \
             fast:\n    upstream_credentials: {pool}\n    members:\n      - {{ model: m }}\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback stand-in upstream\" }}\n"
        ))
}

#[test]
fn the_models_planes_byok_passthrough_still_validates() {
    let (valid, said) = pools_deployment("pools-own", "own", "own").validate();
    assert!(valid, "the control (`own`) validates: {said}");

    let (valid, said) =
        pools_deployment("pools-passthrough", "passthrough", "passthrough").validate();
    assert!(
        valid,
        "the models plane takes the caller's own upstream key (BYOK): a pool and the section default \
         stating `passthrough` validate: {said}"
    );
    assert!(
        !said.contains(REMEDY),
        "no catalog plane is refused for passthrough: {said}"
    );
}

/// The documented format-2 `agents:` section registering [`AGENT`] at a loopback url, pinned by its issuer key
/// (its root in core's `trust:`), its registration stating `mode`.
fn agents_section(mode: &str) -> String {
    format!(
        "agents:\n  format: 2\n  insecure_transport: {{ accept: plaintext, reason: \"loopback test agent\" }}\n  \
         agents:\n    {AGENT}:\n      url: \"http://127.0.0.1:{port}/a2a\"\n      allow_private: true\n      \
         pin: jws_issuer_key\n      upstream_credentials: {mode}\n\
         trust:\n  agents:\n    {AGENT}:\n      root: {{ mechanism: jws_issuer_key, key: \"{ISSUER_KEY}\" }}\n",
        port = common::boot::free_port(),
    )
}

/// One operator request on the admin listener carrying these extra headers.
fn operator(node: &Node, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
    let authorization = bearer(ADMIN_TOKEN);
    let mut all = vec![
        ("Authorization", authorization.as_str()),
        ("Content-Type", "application/json"),
    ];
    all.extend_from_slice(headers);
    send(node.admin, method, path, &all, body)
}

/// The running generation as the operator reads it: `GET /config`'s ETag (its config version).
fn generation(node: &Node) -> String {
    let reply = operator(node, "GET", "/api/v1/admin/config", &[], b"");
    assert_eq!(reply.status, 200, "the config read: {}", reply.text());
    reply
        .header("etag")
        .unwrap_or_else(|| panic!("the config read carries its ETag: {:?}", reply.headers))
        .to_owned()
}

/// The node's own config.yaml and providers.yaml as the apply body, its agent's mode set to `mode`.
fn apply_body(node: &Node, mode: &str) -> Vec<u8> {
    let path = node.config_path();
    let text = std::fs::read_to_string(&path).expect("the node's own config.yaml");
    let text = text.replace(
        "      upstream_credentials: own\n",
        &format!("      upstream_credentials: {mode}\n"),
    );
    assert!(
        text.contains(&format!("      upstream_credentials: {mode}\n")),
        "the body states the agent's mode: {text}"
    );
    let config: json::Value = busbar_contract::yaml::from_str(&text).expect("config.yaml is YAML");
    let providers: json::Value = busbar_contract::yaml::from_str(
        &std::fs::read_to_string(path.with_file_name("providers.yaml"))
            .expect("the node's own providers.yaml"),
    )
    .expect("providers.yaml is YAML");
    json::to_vec(&json::json!({ "config": config, "providers": providers }))
        .expect("the apply body")
}

#[test]
fn an_admin_config_apply_adding_agents_passthrough_is_refused_and_the_generation_is_unchanged() {
    let node = Deployment::new("sec01-apply")
        .section(&agents_section("own"))
        .boot();

    // The control: the same documents with `own` apply.
    let etag = generation(&node);
    let reply = operator(
        &node,
        "POST",
        "/api/v1/admin/config/apply",
        &[("If-Match", etag.as_str())],
        &apply_body(&node, "own"),
    );
    assert_eq!(
        reply.status,
        200,
        "the control (`own`) applies: {}",
        reply.text()
    );
    assert_eq!(
        reply.json()["applied"].as_bool(),
        Some(true),
        "{}",
        reply.text()
    );

    let etag = generation(&node);
    let reply = operator(
        &node,
        "POST",
        "/api/v1/admin/config/apply",
        &[("If-Match", etag.as_str())],
        &apply_body(&node, "passthrough"),
    );
    assert!(
        !(200..300).contains(&reply.status),
        "an apply forwarding the caller's busbar credential to an agent is admitted: {} {}",
        reply.status,
        reply.text()
    );
    let said = reply.text();
    assert!(
        said.contains(&format!("{AGENT}.upstream_credentials: passthrough`"))
            && said.contains(REMEDY),
        "the refusal names the registration and the remedy: {said}"
    );
    assert!(
        said.contains("`agents."),
        "the refusal names the section: {said}"
    );
    assert_eq!(
        generation(&node),
        etag,
        "the refused apply leaves the running generation as it was"
    );
}

/// A 1.5.5 document (no `config_version`, so boot upgrades it in memory) carrying the documented format-2
/// `agents:` section of [`agents_section`], [`AGENT`]'s mode `mode`. 1.5.5 shipped no agents plane, so no 1.5.5
/// release wrote an `agents:` block of its own (a flat, unmarked one is refused by the plane as a shape no release
/// wrote, whatever its mode): the case is an operator adding the 1.6 section to a document not yet upgraded, and
/// the migration must neither drop nor convert its `passthrough`.
fn config_1_5_5(dir: &Path, mode: &str) {
    let signing = common::chat_spend::signing_key(dir);
    std::fs::write(dir.join("providers.yaml"), "{}\n").expect("write providers.yaml");
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "listen: \"127.0.0.1:{data}\"\n\
             store: {{ module: memory }}\n\
             auth:\n  chain: [anonymous]\n  signing_key: {{ file: \"{signing}\" }}\n\
             providers: {{}}\n\
             {agents}",
            data = common::boot::free_port(),
            signing = signing.display(),
            agents = agents_section(mode),
        ),
    )
    .expect("write config.yaml");
}

#[test]
fn a_migrated_1_5_5_agents_passthrough_is_refused_with_the_remedy() {
    // The control: the same 1.5.5 document with `own` validates after busbar-migrate.
    let dir = scratch("1-5-5-own");
    config_1_5_5(&dir, "own");
    let _ = common::boot::migrate(&dir.join("config.yaml"));
    let (valid, said) = validate_in(&dir);
    assert!(valid, "the control (`own`) validates migrated: {said}");
    let _ = std::fs::remove_dir_all(&dir);

    let dir = scratch("1-5-5-passthrough");
    config_1_5_5(&dir, "passthrough");
    let _ = common::boot::migrate(&dir.join("config.yaml"));
    let authored = std::fs::read_to_string(dir.join("config.yaml")).expect("config.yaml");
    let (valid, said) = validate_in(&dir);
    assert!(
        !valid,
        "a 1.5.5 agent forwarding the caller's busbar credential validates migrated: {said}"
    );
    assert!(
        said.contains("passthrough")
            && (said.contains(&format!("agents.{AGENT}"))
                || said.contains(&format!("agents.agents.{AGENT}")))
            && said.contains("`own`"),
        "the refusal names the registration, the word and the remedy: {said}"
    );

    // Boot refuses it too: never converted to `own` nor dropped, and the document is not rewritten.
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let mut gateway = common::chat_spend::Gateway::spawn(
        &dir,
        &dir.join("config.yaml"),
        &dir.join("providers.yaml"),
        data,
        admin,
        &[],
    );
    let log = gateway
        .ready()
        .expect_err("a 1.5.5 agent forwarding the caller's busbar credential boots");
    assert!(
        log.contains("passthrough") && log.contains("`own`"),
        "the boot refusal names the word and the remedy: {log}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("config.yaml")).expect("config.yaml"),
        authored,
        "the refused upgrade writes nothing"
    );
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
}
