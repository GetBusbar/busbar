// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIG-155-SHAPES (owner, 20 Nov: "old settings are migrated, never refused"), through the real
//! binary. Each test boots, or validates, UNEDITED 1.5.5 text (no `config_version`, none of the
//! 1.6 spellings an operator adds to a document by hand) and the first boot's upgrade carries it:
//!
//! 1. a keyed provider whose catalog entry states no `auth:` is dialled with its key;
//! 2. a config with no `auth:` block is written the explicit open chain and the 1.5.5 reach, and
//!    the upgraded document boots again;
//! 3. a 1.5.5 admin token reference passes `--validate`, and its value is never printed;
//! 4. a provider's loopback `http://` token_url keeps answering (its acceptance is written);
//! 5. `auth.chain: []` is upgraded as a config with no `auth:` block is, and the same chain in a
//!    stamped document is refused;
//! 6. the scorekeeper's recorded deployment (an admin token, no data-plane chain) serves its data
//!    plane after the upgrade.
//!
//! The 1.5.5 hook and exporter shapes are in `export_env_secrets.rs` (they need the dropped-in
//! images); the published benchmark's deployment is `benchmark_configuration_boots.rs`.

#![cfg(all(unix, linked_section_pools))]

use crate::common;

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::yaml::prelude::{MappingExt, Value, ValueExt};

/// An OpenAI chat completion, the shape the mock answers.
const COMPLETION: &str = r#"{"id":"chatcmpl-mig","object":"chat.completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#;

/// What the mock's token endpoint hands out.
const TOKEN: &str = r#"{"access_token":"minted-token","token_type":"Bearer","expires_in":3600}"#;

fn workdir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "busbar-mig-155-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// The loopback mock every catalog entry points at: `/token` answers [`TOKEN`], anything else
/// [`COMPLETION`]. Each request's head (request line and headers) is kept in `seen`.
fn mock(seen: Arc<Mutex<Vec<String>>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock upstream");
    let port = listener.local_addr().expect("the mock's address").port();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            if let Some((head, _)) = common::upstream::read_request(&mut conn) {
                let token = head.starts_with("POST /token");
                seen.lock().unwrap_or_else(|p| p.into_inner()).push(head);
                if token {
                    common::upstream::respond(&mut conn, 200, &TOKEN);
                } else {
                    common::upstream::respond(&mut conn, 200, &COMPLETION);
                }
            }
        }
    });
    port
}

fn command(dir: &Path, env: &[(&str, &str)]) -> Command {
    let mut command = Command::new(common::boot::exe());
    command
        .current_dir(dir)
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env("RUST_LOG", "info")
        .stdin(Stdio::null());
    for (key, value) in env {
        command.env(key, value);
    }
    command
}

/// Boot the deployment in `dir`, logging to `log`, and wait until it answers `/healthz` on `data`
/// (the converting first boot upgrades the file and re-executes before it serves).
fn serve(dir: &Path, log: &Path, data: u16, env: &[(&str, &str)]) -> common::boot::Reap {
    let config = dir.join("config.yaml");
    if std::fs::read_to_string(&config)
        .map(|s| !s.contains("config_version:"))
        .unwrap_or(false)
    {
        let _ = common::boot::migrate(&config);
    }
    let file = std::fs::File::create(log).expect("the node's log");
    // Boot can fail before the caller installs its serving-phase log guard. Keep the child's
    // refusal in CI's saved failure output for both an early exit and a health-check timeout.
    let _dump = common::boot::DumpOnPanic(log);
    let mut node = common::boot::Reap(
        command(dir, env)
            .stdout(file.try_clone().expect("the log, twice"))
            .stderr(file)
            .spawn()
            .expect("boot the 1.5.5 deployment"),
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = node.0.try_wait().expect("try_wait") {
            panic!("the 1.5.5 deployment exited at boot ({status:?})");
        }
        assert!(Instant::now() < deadline, "/healthz never answered");
        if common::boot::healthz_answers(data) {
            return node;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// One chat completion for `gpt-4o-mini`, presenting no credential.
fn chat(port: u16) -> Result<(u16, String), String> {
    let body =
        r#"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}],"max_tokens":16}"#;
    let mut stream =
        TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("connect: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(
            format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .map_err(|e| format!("write: {e}"))?;
    let mut buf = String::new();
    stream
        .read_to_string(&mut buf)
        .map_err(|e| format!("read: {e}"))?;
    let status = buf
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("no status line in {buf:?}"))?;
    Ok((status, buf))
}

fn words(value: &Value) -> Option<Vec<String>> {
    value.as_sequence().map(|items| {
        items
            .iter()
            .filter_map(ValueExt::as_str)
            .map(str::to_owned)
            .collect()
    })
}

fn heads(seen: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    seen.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Shape 1: a keyed provider (`api_key: { env }`) whose catalog entry states no `auth:`, in a
/// document with no `auth:` block either, as the published benchmark writes its providers. The
/// upgraded node serves the call and the upstream is sent the provider's own key.
#[test]
fn a_1_5_5_keyed_provider_with_no_auth_style_boots_migrated_and_is_dialled_with_its_key() {
    let dir = workdir("keyed");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = mock(Arc::clone(&seen));
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "listen: 127.0.0.1:{data}\nadmin_listen: \"127.0.0.1:{admin}\"\nproviders:\n  keyed:\n    api_key:\n      env: MIG_KEYED_KEY\n\
             models:\n  gpt-4o-mini:\n    provider: keyed\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("providers.yaml"),
        format!("keyed:\n  protocol: openai\n  base_url: http://127.0.0.1:{upstream}\n"),
    )
    .unwrap();
    let log = dir.join("node.log");
    let node = serve(&dir, &log, data, &[("MIG_KEYED_KEY", "sk-mig-keyed")]);
    let _dump = common::boot::DumpOnPanic(&log);
    let (status, raw) = chat(data).expect("the call is answered");
    drop(node);
    assert_eq!(status, 200, "the keyed provider is served; answer:\n{raw}");
    let sent = heads(&seen);
    assert!(
        sent.iter().any(|head| {
            head.starts_with("POST ") && head.to_ascii_lowercase().contains("bearer sk-mig-keyed")
        }),
        "the upstream is dialled with the provider's key; requests: {sent:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Shape 2: a config with no `auth:` block (1.5.5 ran it as an open relay). Step 0 writes
/// `auth: { chain: [anonymous] }` and the 1.5.5 reach (every pool); the node serves a caller that
/// presents no credential, and the upgraded, stamped document boots again.
#[test]
fn a_1_5_5_config_with_no_auth_block_boots_with_the_open_chain_and_the_1_5_5_reach() {
    let dir = workdir("noauth");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = mock(Arc::clone(&seen));
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "listen: 127.0.0.1:{data}\nadmin_listen: \"127.0.0.1:{admin}\"\nstore:\n  module: memory\nproviders:\n  open:\n    \
             api_key: none\n    \
             insecure_transport: {{ accept: plaintext, reason: \"loopback test mock\" }}\n\
             models:\n  gpt-4o-mini:\n    provider: open\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("providers.yaml"),
        format!("open:\n  protocol: openai\n  base_url: http://127.0.0.1:{upstream}\n"),
    )
    .unwrap();
    let log = dir.join("node.log");
    let node = serve(&dir, &log, data, &[]);
    let dump = common::boot::DumpOnPanic(&log);
    let (status, raw) = chat(data).expect("the call is answered");
    assert_eq!(
        status, 200,
        "a caller presenting no credential is served as on 1.5.5; answer:\n{raw}"
    );
    drop(node);

    let migrated = std::fs::read_to_string(dir.join("config.yaml")).expect("config.yaml");
    let doc: Value = busbar_plugin_sdk::yaml::from_str(&migrated).expect("the migrated YAML");
    assert!(
        doc.get("config_version").is_some(),
        "the first boot stamped the document:\n{migrated}"
    );
    assert_eq!(
        words(doc.at("auth").at("chain")),
        Some(vec!["anonymous".to_owned()]),
        "the explicit open chain is written:\n{migrated}"
    );
    assert_eq!(
        words(
            doc.at("auth")
                .at("role_bindings")
                .at("anonymous")
                .at("*")
                .at("allowed_pools")
        ),
        Some(vec!["*".to_owned()]),
        "the 1.5.5 reach (every pool) is written:\n{migrated}"
    );
    let first = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        first.contains("BUSBAR-8014"),
        "the upgrade says loudly that it wrote the open chain:\n{first}"
    );

    // The upgraded document is a 1.6 document: it boots again, unchanged, and serves the same.
    let again_log = dir.join("again.log");
    let again = serve(&dir, &again_log, data, &[]);
    let _again_dump = common::boot::DumpOnPanic(&again_log);
    let (status, raw) = chat(data).expect("the upgraded document answers");
    assert_eq!(status, 200, "the upgraded document serves; answer:\n{raw}");
    drop(again);
    drop(dump);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Shape 3: a 1.5.5 admin token (`identity-providers.<name>.token: { env }`) under `--validate`.
/// Boot digests the token at step 5; `--validate` opens no secret instance, so it judges the
/// planned document with the digest shape in place and never resolves, or prints, the token.
#[test]
fn a_1_5_5_admin_token_reference_passes_validate_without_printing_the_token() {
    const TOKEN_VALUE: &str = "mig-155-admin-token-value";
    let dir = workdir("admin-token");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "listen: \"127.0.0.1:{data}\"\nadmin_listen: \"127.0.0.1:{admin}\"\nadmin_require_mtls: false\n\
             store: {{ module: memory }}\nidentity-providers:\n  admin-tokens:\n    module: admin-tokens\n    \
             token: {{ env: BUSBAR_ADMIN_TOKEN }}\nauth:\n  chain: [keys]\n  signing_key: {{ file: \"{}\" }}\n  \
             admin_auth: [admin-tokens]\nproviders:\n  mock:\n    api_key: none\nmodels:\n  m:\n    provider: mock\n",
            signing.display()
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("providers.yaml"),
        "mock:\n  protocol: openai\n  base_url: \"https://127.0.0.1:9\"\n",
    )
    .unwrap();
    // Unstamped 1.5.5 config is refused by --validate with BUSBAR-9007 naming busbar-migrate
    // without writing anything; after busbar-migrate it passes --validate without ever resolving
    // or printing the admin token.
    let planned = command(&dir, &[("BUSBAR_ADMIN_TOKEN", TOKEN_VALUE)])
        .arg("--validate")
        .output()
        .expect("run busbar --validate on unstamped");
    let planned_said = format!(
        "{}{}",
        String::from_utf8_lossy(&planned.stdout),
        String::from_utf8_lossy(&planned.stderr)
    );
    assert!(
        !planned.status.success(),
        "unstamped 1.5.5 config must be refused before busbar-migrate:\n{planned_said}"
    );
    assert!(
        planned_said.contains("BUSBAR-9007") && planned_said.contains("busbar-migrate"),
        "validate refusal must name BUSBAR-9007 and busbar-migrate:\n{planned_said}"
    );
    let on_disk = std::fs::read_to_string(dir.join("config.yaml")).expect("config.yaml");
    assert!(
        !on_disk.contains("config_version"),
        "--validate writes nothing:\n{on_disk}"
    );
    let _ = common::boot::migrate(&dir.join("config.yaml"));
    let out = command(&dir, &[("BUSBAR_ADMIN_TOKEN", TOKEN_VALUE)])
        .arg("--validate")
        .output()
        .expect("run busbar --validate");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "--validate refuses a migrated 1.5.5 admin token ({}):\n{said}",
        out.status
    );
    assert!(
        !said.contains(TOKEN_VALUE),
        "the admin token never reaches --validate's output:\n{said}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Shape 4: a provider whose `auth: oauth-client-credentials` fetches its tokens from a loopback
/// `http://` token_url (1.5.5 allowed it with no setting). The upgrade writes the provider's own
/// plaintext acceptance and the node boots; the loopback mint stays refused R_DENIED.
#[test]
fn a_1_5_5_loopback_http_token_url_migrates_boots_and_its_mint_is_refused() {
    let dir = workdir("token-url");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = mock(Arc::clone(&seen));
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "listen: 127.0.0.1:{data}\nadmin_listen: \"127.0.0.1:{admin}\"\nproviders:\n  oauth:\n    api_key:\n      env: MIG_OAUTH_CLIENT\n\
             models:\n  gpt-4o-mini:\n    provider: oauth\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("providers.yaml"),
        format!(
            "oauth:\n  protocol: openai\n  base_url: http://127.0.0.1:{upstream}\n  \
             auth: oauth-client-credentials\n  token_url: http://127.0.0.1:{upstream}/token\n  \
             scope: api\n"
        ),
    )
    .unwrap();
    let log = dir.join("node.log");
    let node = serve(
        &dir,
        &log,
        data,
        &[("MIG_OAUTH_CLIENT", "client-id:client-secret")],
    );
    let _dump = common::boot::DumpOnPanic(&log);
    let (status, raw) = chat(data).expect("the call is answered");
    drop(node);
    // The loopback mint is refused R_DENIED (error_kind=4) exactly as coded: the refusal is never weakened,
    // so the call is answered 503 and no token is minted or sent. The 1.5.5 text still migrated and booted.
    assert_eq!(status, 503, "the refused mint answers 503; answer:\n{raw}");
    let sent = heads(&seen);
    assert!(
        !sent.iter().any(|head| head.starts_with("POST /token")),
        "the refused loopback http mint never reaches the token endpoint; requests: {sent:?}"
    );
    assert!(
        !sent
            .iter()
            .any(|head| head.to_ascii_lowercase().contains("bearer minted-token")),
        "no minted token is sent upstream; requests: {sent:?}"
    );
    let said = std::fs::read_to_string(&log).expect("node.log");
    assert!(
        said.contains("BUSBAR-8026") && said.contains("error_kind=4"),
        "the mint is refused R_DENIED (BUSBAR-8026, error_kind=4):\n{said}"
    );
    let migrated = std::fs::read_to_string(dir.join("config.yaml")).expect("config.yaml");
    let doc: Value = busbar_plugin_sdk::yaml::from_str(&migrated).expect("the migrated YAML");
    assert!(
        doc.at("providers")
            .at("oauth")
            .at("insecure_transport")
            .is_mapping(),
        "the provider's own acceptance is written:\n{migrated}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The 1.5.5 document with `auth.chain: []` (its Docker default's open front door).
const EMPTY_CHAIN_1_5_5: &str = include_str!("fixtures/upgrade_1_5_5/empty_chain.yaml");
/// The scorekeeper's recorded 1.5.5 deployment: an admin token and no data-plane chain.
const ADMIN_TOKEN_ONLY_1_5_5: &str = include_str!("fixtures/upgrade_1_5_5/admin_token_only.yaml");
/// The public benchmark's catalog, which the recorded deployment reads.
const BENCHMARK_PROVIDERS: &str = include_str!("fixtures/benchmark-busbar/providers.gen.yaml.tmpl");

/// The document the first boot wrote in `dir`: stamped, with the one open form of the 1.5.5 empty
/// chain (`auth.chain: [anonymous]` and the 1.5.5 reach, every pool); `log` holds the BUSBAR-8014
/// line naming the 1.5.5 `spelling` it found.
fn upgraded_to_the_open_chain(dir: &Path, log: &Path, _spelling: &str) -> Value {
    let migrated = std::fs::read_to_string(dir.join("config.yaml")).expect("config.yaml");
    let doc: Value = busbar_plugin_sdk::yaml::from_str(&migrated).expect("the migrated YAML");
    assert!(
        doc.get("config_version").is_some(),
        "the first boot stamped the document:\n{migrated}"
    );
    assert_eq!(
        words(doc.at("auth").at("chain")),
        Some(vec!["anonymous".to_owned()]),
        "the 1.5.5 empty chain is written as the explicit open chain:\n{migrated}"
    );
    assert_eq!(
        words(
            doc.at("auth")
                .at("role_bindings")
                .at("anonymous")
                .at("*")
                .at("allowed_pools")
        ),
        Some(vec!["*".to_owned()]),
        "the 1.5.5 reach (every pool) is written:\n{migrated}"
    );
    let said = std::fs::read_to_string(log).unwrap_or_default();
    assert!(
        said.contains("BUSBAR-8014"),
        "the boot says loudly that it is running an open chain (BUSBAR-8014):\n{said}"
    );
    doc
}

/// Boot the deployment in `dir`, logging to `log`: it must exit non-zero without ever answering
/// `/healthz` on `data`. Its log.
fn refused_at_boot(dir: &Path, log: &Path, data: u16, env: &[(&str, &str)]) -> String {
    let file = std::fs::File::create(log).expect("the node's log");
    let mut node = common::boot::Reap(
        command(dir, env)
            .stdout(file.try_clone().expect("the log, twice"))
            .stderr(file)
            .spawn()
            .expect("boot the 1.6 document"),
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = node.0.try_wait().expect("try_wait") {
            break status;
        }
        let said = std::fs::read_to_string(log).unwrap_or_default();
        assert!(
            !common::boot::healthz_answers(data),
            "the 1.6 document boots and serves; log:\n{said}"
        );
        assert!(
            Instant::now() < deadline,
            "the 1.6 document neither serves nor exits; log:\n{said}"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let said = std::fs::read_to_string(log).unwrap_or_default();
    assert!(
        !status.success(),
        "the 1.6 document is refused ({status:?}); log:\n{said}"
    );
    said
}

/// Shape 5 (designer 2A, YAML-3.0-MOVE r3 ruling: MATCH): `auth.chain: []` in a 1.5.5 document is
/// the open front door 1.5.5 booted (1.5.5 `main.rs:3057-3066`, "an explicit empty chain (operator
/// opted in)"). The first boot upgrades it to the one open form a config with no `auth:` block
/// gets, serves a caller that presents no credential, and says so in a BUSBAR-8014 line. The 1.6
/// reader stays strict: the same chain in the stamped document is refused, naming `auth.chain`.
#[test]
fn a_1_5_5_empty_chain_boots_open_with_the_1_5_5_reach_and_in_a_1_6_document_is_refused() {
    let dir = workdir("empty-chain");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = mock(Arc::clone(&seen));
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    std::fs::write(
        dir.join("config.yaml"),
        EMPTY_CHAIN_1_5_5
            .replace("{DATA_PORT}", &data.to_string())
            .replace("{ADMIN_PORT}", &admin.to_string())
            .replace(
                "api_key: none",
                "api_key: none\n    insecure_transport: { accept: plaintext, reason: \"loopback test mock\" }",
            ),
    )
    .unwrap();
    std::fs::write(
        dir.join("providers.yaml"),
        format!("open:\n  protocol: openai\n  base_url: http://127.0.0.1:{upstream}\n"),
    )
    .unwrap();
    let log = dir.join("node.log");
    let node = serve(&dir, &log, data, &[]);
    let dump = common::boot::DumpOnPanic(&log);
    let (status, raw) = chat(data).expect("the call is answered");
    assert_eq!(
        status, 200,
        "a caller presenting no credential is served as on 1.5.5; answer:\n{raw}"
    );
    drop(node);
    let mut doc = upgraded_to_the_open_chain(&dir, &log, "`auth.chain: []`");

    // The same chain written in the stamped (1.6) document: refused at boot, never served.
    let auth = doc
        .get_mut("auth")
        .and_then(|auth| auth.as_mapping_mut())
        .expect("the upgraded `auth:` block");
    auth.insert_key("chain", Value::Array(Vec::new()));
    auth.remove_key("role_bindings");
    let stamped = busbar_plugin_sdk::yaml::to_string(&doc).expect("the 1.6 document");
    std::fs::write(dir.join("config.yaml"), &stamped).unwrap();
    let refused_log = dir.join("refused.log");
    let said = refused_at_boot(&dir, &refused_log, data, &[]);
    assert!(
        said.contains("auth.chain is empty: no verifier"),
        "the 1.6 document's empty chain is refused, naming `auth.chain`:\n{said}\n\
         the document:\n{stamped}"
    );
    drop(dump);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Shape 6 (PT1-NEW-FROM-SCOREKEEPER): the scorekeeper's recorded 1.5.5 deployment states an
/// admin token and no data-plane chain (`auth: { admin_auth: [admin-tokens] }`). 1.5.5 ran its
/// data plane open; dev migrated it to an EMPTY chain and answered nothing. The upgraded node
/// keeps the admin chain as written, serves a data request from a caller that presents no
/// credential, and dials the upstream with the provider's own key.
#[test]
fn the_recorded_1_5_5_admin_token_only_deployment_boots_open_and_serves_a_data_request() {
    let dir = workdir("admin-token-only");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = mock(Arc::clone(&seen));
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    std::fs::write(
        dir.join("config.yaml"),
        ADMIN_TOKEN_ONLY_1_5_5
            .replace("{GW_PORT}", &data.to_string())
            .replace("{ADMIN_PORT}", &admin.to_string()),
    )
    .unwrap();
    std::fs::write(
        dir.join("providers.yaml"),
        BENCHMARK_PROVIDERS.replace("{MOCK_PORT}", &upstream.to_string()),
    )
    .unwrap();
    let env = [
        ("BENCH_MOCK_KEY", "sk-mig-bench"),
        (
            "BENCH_BEDROCK_KEY",
            "AKIAMOCKACCESSKEY:mock-secret-access-key",
        ),
        ("BUSBAR_ADMIN_TOKEN", "mig-155-bench-admin-token"),
        ("BUSBAR_STATE_FILE", ""),
    ];
    let log = dir.join("node.log");
    let node = serve(&dir, &log, data, &env);
    let dump = common::boot::DumpOnPanic(&log);
    let (status, raw) = chat(data).expect("the data request is answered");
    drop(node);
    assert_eq!(
        status, 200,
        "the 1.5.5 open data plane is served after the upgrade; answer:\n{raw}"
    );
    let sent = heads(&seen);
    assert!(
        sent.iter().any(|head| {
            head.starts_with("POST ") && head.to_ascii_lowercase().contains("bearer sk-mig-bench")
        }),
        "the upstream is dialled with the provider's key; requests: {sent:?}"
    );
    let doc = upgraded_to_the_open_chain(&dir, &log, "an `auth:` block with no `chain:`");
    assert_eq!(
        words(doc.at("auth").at("admin_auth")),
        Some(vec!["admin-tokens".to_owned()]),
        "the admin chain is kept as written"
    );
    drop(dump);
    let _ = std::fs::remove_dir_all(&dir);
}
