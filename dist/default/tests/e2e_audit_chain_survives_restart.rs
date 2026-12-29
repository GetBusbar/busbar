// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AUDIT-CHAIN-STABLE (MAIN ruling, 9 Dec 2026; docs/configuration.md `node`, docs/operations.md HA
//! audit, CHANGELOG 1.6.0): a node's admin audit chain is named by its stable node id, so a restart
//! continues it. The real binary over a store-sqlite store with `node.id: audit-restart`: boot,
//! one audited admin act, stop; boot again on the same store, another audited act. `GET /audit`
//! with `chain=audit-restart` is ONE chain holding both boots' rows: `seq` runs 1..n with no gap,
//! every `prev_hash` is the row before's `hash` across the restart, and the first boot's rows are
//! unchanged.

#![cfg(unix)]

use crate::common;

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::json;

const ADMIN_TOKEN: &str = "audit-chain-restart-admin";
const NODE_ID: &str = "audit-restart";
const BOOT: Duration = Duration::from_secs(30);

fn fixture_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-audit-chain-restart-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("plugins")).unwrap();
    std::fs::write(dir.join("providers.yaml"), "{}\n").unwrap();
    dir
}

fn write_config(dir: &Path, data: u16, admin: u16, store: &json::Value) {
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "config_version: 1\nlisten: \"127.0.0.1:{data}\"\nadmin_listen: \"127.0.0.1:{admin}\"\n\
             listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test listener\" }}\n\
             admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test admin listener\" }}\n\
             admin_require_mtls: false\nnode: {{ id: {NODE_ID} }}\nplugins: {plugins}\nstore: {store}\n\
             identity-providers:\n  admin-tokens:\n    module: admin-tokens\n    \
             settings: {{ sha256: \"{admin_sha}\" }}\n\
             auth:\n  chain: [anonymous]\n  admin_auth: [admin-tokens]\n  \
             role_bindings:\n    anonymous:\n      \"*\": {{ allowed_pools: [] }}\nproviders: {{}}\n",
            plugins = common::plugins::trusted_config_document(&dir.join("plugins")),
            admin_sha = common::plugins::sha256(ADMIN_TOKEN.as_bytes()),
        ),
    )
    .unwrap();
}

fn read(path: &Path) -> String {
    let mut text = String::new();
    if let Ok(mut file) = std::fs::File::open(path) {
        let _ = file.read_to_string(&mut text);
    }
    text
}

struct Node {
    child: common::boot::Reap,
    log: PathBuf,
}

impl Node {
    fn boot(dir: &Path, name: &str) -> Self {
        let log = dir.join(format!("{name}.log"));
        let out = std::fs::File::create(&log).unwrap();
        let child = Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .env_remove("BUSBAR_PROVIDERS")
            .env_remove("BUSBAR_DATA_DIR")
            .env("RUST_LOG", "info")
            .env(
                common::credentials::HARNESS_FIRST_PARTY_KEY_ENV,
                common::credentials::harness_release_key_hex(),
            )
            .stdin(Stdio::null())
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .spawn()
            .expect("spawn busbar");
        let mut node = Self {
            child: common::boot::Reap(child),
            log,
        };
        let deadline = Instant::now() + BOOT;
        while !common::boot::log_shows_data_and_admin_listening(&node.text()) {
            if let Some(status) = node.child.try_wait().expect("try_wait") {
                panic!("busbar exited ({status}):\n{}", node.text());
            }
            assert!(
                Instant::now() < deadline,
                "busbar did not listen:\n{}",
                node.text()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        node
    }

    fn text(&self) -> String {
        read(&self.log)
    }

    fn stop(mut self) -> String {
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(self.child.id().to_string())
            .status();
        let deadline = Instant::now() + BOOT;
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                assert!(
                    status.success(),
                    "the graceful drain failed ({status}):\n{}",
                    self.text()
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "busbar did not stop:\n{}",
                self.text()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        self.text()
    }
}

/// One admin request: its status and body.
fn admin(method: reqwest::Method, port: u16, path: &str) -> (u16, String) {
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    rt.block_on(async {
        let answer = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("client")
            .request(
                method,
                format!("http://127.0.0.1:{port}/api/v1/admin{path}"),
            )
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {ADMIN_TOKEN}"),
            )
            .send()
            .await
            .expect("admin request");
        let status = answer.status().as_u16();
        (status, answer.text().await.unwrap_or_default())
    })
}

fn seq(row: &json::Value) -> u64 {
    match row["seq"].as_u64() {
        Some(seq) => seq,
        None => row["seq"]
            .as_str()
            .and_then(|seq| seq.parse().ok())
            .unwrap_or_else(|| panic!("a row states its seq: {row}")),
    }
}

fn text_of(row: &json::Value, field: &str) -> String {
    row[field].as_str().unwrap_or_default().to_owned()
}

/// The node's chain, oldest first: `(seq, prev_hash, hash, full_row)` per row.
fn chain(admin_port: u16) -> Vec<(u64, String, String, json::Value)> {
    let (status, body) = admin(
        reqwest::Method::GET,
        admin_port,
        &format!("/audit?chain={NODE_ID}&order=asc&limit=1000"),
    );
    assert_eq!(status, 200, "the chain read: {body}");
    let page = json::parse_value(body.as_bytes()).expect("the audit page is JSON");
    let rows = page["items"]
        .as_array()
        .unwrap_or_else(|| panic!("an audit page has items: {body}"));
    let mut rows: Vec<_> = rows
        .iter()
        .map(|row| {
            assert_eq!(
                text_of(row, "chain"),
                NODE_ID,
                "a chain read serves that chain only: {row}"
            );
            (
                seq(row),
                text_of(row, "prev_hash"),
                text_of(row, "hash"),
                row.clone(),
            )
        })
        .collect();
    rows.sort_by_key(|row| row.0);
    rows
}

/// An audited admin act (a reload: its attempt is an audit row, whatever it answers), then the
/// chain once it holds more than `after` rows.
fn audited_act(
    node: &Node,
    admin_port: u16,
    after: usize,
) -> Vec<(u64, String, String, json::Value)> {
    let _ = admin(reqwest::Method::POST, admin_port, "/config/reload");
    let deadline = Instant::now() + BOOT;
    loop {
        let rows = chain(admin_port);
        if rows.len() > after {
            return rows;
        }
        assert!(
            Instant::now() < deadline,
            "the audited act reached the node's chain ({} rows, wanted more than {after}):\n{}",
            rows.len(),
            node.text()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_restart_continues_the_nodes_one_audit_chain() {
    let dir = fixture_dir("continues");
    let (data, admin_port) = (common::boot::free_port(), common::boot::free_port());
    common::fresh_namespace::stage(&dir);
    let selection = common::fresh_namespace::selection(&dir).expect("the staged Store selection");
    let store =
        json::parse_value(selection.to_string().as_bytes()).expect("the staged Store selection");
    write_config(&dir, data, admin_port, &store);

    let first = Node::boot(&dir, "first");
    let before = audited_act(&first, admin_port, 0);
    let log = first.stop();

    let second = Node::boot(&dir, "second");
    // Every row the first boot made durable before it stopped, then the second boot's act.
    let held = chain(admin_port);
    assert!(
        held.len() >= before.len(),
        "the restart restores the first boot's rows: {held:?}\nfirst boot:\n{log}"
    );
    assert_eq!(
        held[..before.len()],
        before[..],
        "the first boot's rows are unchanged across restart: {held:?}\nfirst boot:\n{log}"
    );
    let after = audited_act(&second, admin_port, held.len());
    let text = second.stop();

    assert_eq!(
        after[..held.len()],
        held[..],
        "the first boot's rows are unchanged\n{text}"
    );
    for (at, row) in after.iter().enumerate() {
        assert_eq!(
            row.0,
            at as u64 + 1,
            "seq runs 1..n in the one chain, across the restart: {after:?}"
        );
    }
    assert_eq!(after[0].1, "", "the chain's genesis: {after:?}");
    for pair in after.windows(2) {
        assert_eq!(
            pair[1].1, pair[0].2,
            "row {} links the row before it, across the restart: {after:?}",
            pair[1].0
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Send a uniquely identified operation, or redeliver exactly that operation after restart.
/// The replay header proves the durable idempotency claim was recovered by the new process.
fn keyed_reload(port: u16, id: &str, replay: bool) -> String {
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    rt.block_on(async {
        let answer = reqwest::Client::builder()
            .timeout(BOOT)
            .build()
            .expect("client")
            .post(format!(
                "http://127.0.0.1:{port}/api/v1/admin/config/reload"
            ))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {ADMIN_TOKEN}"),
            )
            .header("x-request-id", id)
            .header("idempotency-key", id)
            .send()
            .await
            .expect("keyed reload");
        let status = answer.status();
        let replayed = answer
            .headers()
            .get("idempotent-replayed")
            .is_some_and(|value| value == "true");
        let body = answer.text().await.expect("reload body");
        assert!(status.is_success(), "reload {id}: {status}: {body}");
        assert_eq!(replayed, replay, "reload {id}: {body}");
        body
    })
}

fn assert_exact_reload_ids(rows: &[(u64, String, String, json::Value)], ids: &[String]) {
    let reloads: Vec<_> = rows
        .iter()
        .filter(|row| row.3["action"].as_str() == Some("config.reload"))
        .collect();
    assert_eq!(
        reloads.len(),
        ids.len(),
        "no missing or additional reload rows: {rows:?}"
    );
    for id in ids {
        let matching: Vec<_> = reloads
            .iter()
            .filter(|row| row.3["client_request_id"].as_str() == Some(id.as_str()))
            .collect();
        assert_eq!(
            matching.len(),
            1,
            "operation {id} persisted exactly once: {rows:?}"
        );
        assert_eq!(matching[0].3["outcome"].as_str(), Some("applied"));
        assert_eq!(matching[0].3["idempotency_key"].as_str(), Some(id.as_str()));
    }
    for (at, row) in rows.iter().enumerate() {
        assert_eq!(
            row.0,
            at as u64 + 1,
            "no sequence gap or duplicate: {rows:?}"
        );
        assert!(!row.2.is_empty(), "a persisted row has its hash");
        let previous = if at == 0 { "" } else { rows[at - 1].2.as_str() };
        assert_eq!(
            row.1, previous,
            "the persisted chain remains linked: {rows:?}"
        );
    }
}

#[test]
fn drained_audit_operations_survive_two_restarts_and_redelivery_exactly_once() {
    let dir = fixture_dir("redelivery");
    let (data, admin_port) = (common::boot::free_port(), common::boot::free_port());
    common::fresh_namespace::stage(&dir);
    let selection = common::fresh_namespace::selection(&dir).expect("the staged Store selection");
    let store = json::parse_value(selection.to_string().as_bytes()).expect("Store selection JSON");
    write_config(&dir, data, admin_port, &store);

    let ids: Vec<_> = (0..8).map(|i| format!("audit-drain-{i}")).collect();
    let first = Node::boot(&dir, "first");
    let mut answers = Vec::new();
    for id in &ids[..4] {
        answers.push(keyed_reload(admin_port, id, false));
    }
    // No /audit read or polling before SIGTERM: only the writer and graceful drain can persist
    // these rows. A fresh process must recover the actual Store, not the old process's cache.
    let first_log = first.stop();
    let second = Node::boot(&dir, "second");
    let held = chain(admin_port);
    assert_exact_reload_ids(&held, &ids[..4]);
    for (id, answer) in ids[..4].iter().zip(&answers) {
        assert_eq!(
            &keyed_reload(admin_port, id, true),
            answer,
            "restart replays the original response for {id}: {first_log}"
        );
    }
    assert_eq!(
        chain(admin_port),
        held,
        "redelivery must not append duplicate audit rows"
    );
    for id in &ids[4..] {
        answers.push(keyed_reload(admin_port, id, false));
    }
    let second_log = second.stop();

    let third = Node::boot(&dir, "third");
    let recovered = chain(admin_port);
    assert_exact_reload_ids(&recovered, &ids);
    assert_eq!(
        &recovered[..held.len()],
        &held,
        "already persisted rows remain unchanged after another drain: {second_log}"
    );
    for (id, answer) in ids.iter().zip(&answers) {
        assert_eq!(
            &keyed_reload(admin_port, id, true),
            answer,
            "both generations of claims replay after the second restart: {id}"
        );
    }
    assert_eq!(
        chain(admin_port),
        recovered,
        "repeated recovery and redelivery neither lose nor duplicate audit rows"
    );
    third.stop();
    std::fs::remove_dir_all(dir).expect("remove fixture");
}
