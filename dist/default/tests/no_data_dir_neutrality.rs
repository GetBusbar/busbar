// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![cfg(unix)]
#![cfg(linked_section_pools)]

mod common;
mod e2e_support;

use busbar_contract::json::{json, Value};
use e2e_support::{bearer, send, Deployment, Scripted, ADMIN_TOKEN, WAIT};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};

/// One Anthropic provider (`mock`, at the scripted far end), the model `test-model` on it and
/// the pool `e2e` over it: the deployment the request below is served by.
const POOLS: &str = "pools:\n  models:\n    test-model:\n      provider: mock\n  \
     insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n  \
     e2e:\n    members:\n      - { model: test-model }\n";

/// An Anthropic Messages answer reporting one input and one output token.
fn message_answer() -> Value {
    json!({
        "id": "msg_neutrality", "type": "message", "role": "assistant", "model": "test-model",
        "content": [{"type": "text", "text": "ok"}],
        "stop_reason": "end_turn", "stop_sequence": null,
        "usage": {"input_tokens": 1, "output_tokens": 1}
    })
}

/// The variable a runner names the dropped-in prometheus export image by (the
/// `export-prometheus` row of `busbar-ci-checks test-libs`).
const PROMETHEUS_IMAGE: &str = "BUSBAR_TEST_EXPORT_PROMETHEUS_CDYLIB";

/// The prometheus sink as an operator configures it. The deployment names no `data_dir`.
const EXPORT: &str =
    "export:\n  metrics: { module: prometheus, settings: { buffer_seconds: 60 } }\n";

/// What the harness itself writes into a node's directory. Anything else after boot is
/// something the node persisted.
const HARNESS_ENTRIES: &[&str] = &[
    "config.yaml",
    "providers.yaml",
    "signing.key",
    "node.log",
    "plugins/",
];

const LEDGER_SERIES: &[&str] = &[
    "busbar_ledger_",
    "busbar_journal_",
    "busbar_hold_",
    "busbar_wal_",
];

const LEDGER_BOOT_WORDS: &[&str] = &[
    "keyset",
    "data_dir",
    "data-dir",
    "data dir",
    "wal ",
    "wal_",
    "journal",
    "record rate",
    "record_rate",
];

#[test]
fn no_ledger_series_and_no_keyset_lines_without_data_dir() {
    let upstream = Scripted::start(200, &message_answer());
    let node = Deployment::new("neutrality")
        .keyless_provider("mock", "anthropic", &upstream.url(""))
        .section(POOLS)
        .staged_release_image("export", PROMETHEUS_IMAGE)
        .section(EXPORT)
        .boot();
    let dir = node
        .config_path()
        .parent()
        .expect("the node's directory")
        .to_path_buf();

    // The node is up: the directory holds what the harness wrote and nothing the node added.
    let before = snapshot(&dir);
    let unexpected: Vec<&String> = before
        .iter()
        .filter(|p| !HARNESS_ENTRIES.contains(&p.as_str()) && !p.starts_with("plugins/"))
        .collect();
    assert!(
        before.len() >= 3,
        "the fixture directory snapshotted to {} paths. A snapshot that sees nothing compares \
         nothing, and this assertion would then pass on a node that wrote a whole ledger tree.",
        before.len()
    );
    assert!(
        unexpected.is_empty(),
        "the directory of a node without a data dir holds only the harness's files after boot; \
         unexpected: {unexpected:?}"
    );

    let key = node.mint(&json!({ "name": "neutrality", "allowed_pools": ["e2e"] }));
    let authorization = bearer(&key.token);
    let chat = send(
        node.data,
        "POST",
        "/v1/messages",
        &[
            ("Authorization", authorization.as_str()),
            ("anthropic-version", "2023-06-01"),
            ("Content-Type", "application/json"),
        ],
        br#"{"model":"e2e","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#,
    );
    assert_eq!(
        chat.status,
        200,
        "the one request is served (a refused request meters nothing, and the books it would \
         have written are what this test looks for): {}",
        chat.text()
    );

    let operator = bearer(ADMIN_TOKEN);
    let scrape = [("Authorization", operator.as_str())];
    let mut status = 0u16;
    let mut body = String::new();
    let ready = wait_for(WAIT, || {
        let reply = send(node.admin, "GET", "/metrics", &scrape, &[]);
        status = reply.status;
        body = reply.text();
        status == 200
    });
    assert!(
        ready,
        "GET /metrics never answered 200 within {WAIT:?} (last status {status}); chat answered {}; \
         last exposition:\n{body}",
        chat.status
    );
    assert!(
        !body.is_empty() && body.contains("# HELP"),
        "a 200 /metrics response must never be empty or partial — a cold-worker scrape must be \
         REFUSED (non-200), not answered 200 with nothing to show; got an empty/HELP-less body \
         instead: {body:?}"
    );
    let body = body.as_str();
    assert!(
        body.contains("busbar_"),
        "the exposition must carry busbar's own series (a bare 200 proves nothing); chat answered \
         {}; exposition:\n{body}",
        chat.status
    );
    let leaked: Vec<&str> = body
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter(|l| LEDGER_SERIES.iter().any(|p| l.starts_with(p)))
        .collect();
    assert!(
        leaked.is_empty(),
        "no ledger/journal/hold/WAL series may appear on a config without data_dir; found:\n{}",
        leaked.join("\n")
    );

    let log_text = node.log();
    let leaked_lines: Vec<&str> = log_text
        .lines()
        .filter(|l| {
            let lower = l.to_ascii_lowercase();
            LEDGER_BOOT_WORDS.iter().any(|w| lower.contains(w))
        })
        .collect();
    assert!(
        leaked_lines.is_empty(),
        "no keyset / data-dir / WAL / journal / record-rate line may be logged on a config \
         without data_dir; found:\n{}",
        leaked_lines.join("\n")
    );

    let after = snapshot(&dir);
    let appeared: Vec<&String> = after.difference(&before).collect();
    let vanished: Vec<&String> = before.difference(&after).collect();
    assert!(
        appeared.is_empty(),
        "a config WITHOUT a data dir persisted something. These paths did not exist after boot \
         and exist after one request + one scrape:\n{}\n\
         Durability is a data-dir property; without one the node holds its books in memory and \
         leaves the filesystem exactly as it found it.",
        appeared
            .iter()
            .map(|p| format!("  + {p}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        vanished.is_empty(),
        "the node REMOVED files from the config's own directory:\n{}",
        vanished
            .iter()
            .map(|p| format!("  - {p}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

fn snapshot(dir: &Path) -> BTreeSet<String> {
    fn walk(base: &Path, at: &Path, out: &mut BTreeSet<String>) {
        let entries = std::fs::read_dir(at)
            .unwrap_or_else(|err| panic!("cannot snapshot {}: {err}", at.display()));
        for entry in entries {
            let entry =
                entry.unwrap_or_else(|err| panic!("cannot read entry in {}: {err}", at.display()));
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let is_dir = entry
                .file_type()
                .unwrap_or_else(|err| panic!("cannot classify {}: {err}", path.display()))
                .is_dir();
            out.insert(if is_dir { format!("{rel}/") } else { rel });
            if is_dir {
                walk(base, &path, out);
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(dir, dir, &mut out);
    out
}

fn wait_for(budget: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    cond()
}
