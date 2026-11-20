// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `/healthz` after an apply, through the real binary (NEEDS 527, the Console's proof H1). The
//! engine never depends on the Console (DONE.md statement 8): once an operator has applied a
//! config, the data listener's `/healthz` answers 200 while the upstream is reachable, with no data
//! request in between and whether or not anything is connected to the admin listener. Only an
//! upstream outage makes it answer 503 (docs/operations.md "Listeners and health checks"), and the
//! next probe after the upstream returns answers 200 again.

#![cfg(unix)]

mod common;
mod e2e_support;

use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{bearer, chat_answer, send, Reply, ADMIN_TOKEN, WAIT};

/// The SHA-256 of [`ADMIN_TOKEN`]: the operator credential the admin-tokens plugin holds.
const ADMIN_TOKEN_SHA256: &str = "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";

/// The one priced model the pool serves.
const MODEL: &str = "health-after-apply-model";

/// The documented outage answer of `/healthz` (crates/busbar-kernel/src/endpoints.rs).
const OUTAGE_BODY: &str = "no usable lanes";

/// A loopback upstream that answers every request with one priced chat completion, and that the
/// test can stop (its port then refuses every dial) and start again on the same port.
struct Upstream {
    port: u16,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl Upstream {
    fn start(port: u16) -> Upstream {
        let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind the upstream");
        let port = listener.local_addr().expect("its address").port();
        listener
            .set_nonblocking(true)
            .expect("a non-blocking accept");
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let accept = std::thread::spawn(move || {
            let answer = chat_answer(7, 3).to_string();
            while !stopped.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut conn, _)) => {
                        let answer = answer.clone();
                        std::thread::spawn(move || {
                            if conn.set_nonblocking(false).is_err() {
                                return;
                            }
                            if common::upstream::read_request(&mut conn).is_some() {
                                common::upstream::respond(&mut conn, 200, &answer);
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {}
                }
            }
            // The listener is dropped here: the port refuses every later dial.
        });
        Upstream {
            port,
            stop,
            accept: Some(accept),
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Stop accepting and close the port; returns the port to start again on.
    fn stop(mut self) -> u16 {
        self.halt();
        self.port
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.halt();
    }
}

/// The rate card entry pricing [`MODEL`] per token, every open class explicit 0.
fn rate_card() -> Value {
    json!({
        MODEL: {
            "input_utok": 2000, "output_utok": 8000,
            "units": {
                "search_units": 0, "classifications": 0, "web_fetch_requests": 0,
                "unitemized_tokens": 0, "images": 0, "audio_ms": 0,
                "guardrail_automated_reasoning_policies": 0,
                "guardrail_automated_reasoning_policy_units": 0,
                "guardrail_content_policy_image_units": 0,
                "guardrail_content_policy_units": 0,
                "guardrail_contextual_grounding_policy_units": 0,
                "guardrail_sensitive_information_policy_free_units": 0,
                "guardrail_sensitive_information_policy_units": 0,
                "guardrail_topic_policy_units": 0,
                "guardrail_word_policy_units": 0
            }
        }
    })
}

/// The deployment (`config.yaml`) and its provider library (`providers.yaml`): one keyed provider
/// on the loopback upstream, actively probed, one priced model, one pool over it. The files the
/// node boots from are written from the very documents the operator applies.
fn deployment(dir: &Path, data: u16, admin: u16, upstream: &Upstream) -> (Value, Value) {
    let signing = common::chat_spend::signing_key(dir);
    let config = json!({
        "config_version": 1,
        "listen": format!("127.0.0.1:{data}"),
        "admin_listen": format!("127.0.0.1:{admin}"),
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "loopback test node" },
        "admin_listen_insecure_transport": { "accept": ["plaintext"], "reason": "loopback test node" },
        "admin_require_mtls": false,
        "store": { "module": "memory" },
        "public_url": format!("http://127.0.0.1:{data}"),
        "identity-providers": {
            "admin-tokens": { "module": "admin-tokens", "settings": { "sha256": ADMIN_TOKEN_SHA256 } }
        },
        "auth": {
            "chain": ["keys"],
            "signing_key": { "file": signing.display().to_string() },
            "admin_auth": ["admin-tokens"]
        },
        "providers": {
            "mock": {
                "api_key": { "env": "MOCK_KEY" },
                "health": { "mode": "active", "interval_secs": 1, "timeout_secs": 1 }
            }
        },
        "models": { MODEL: { "provider": "mock" } },
        "pools": { "priced": { "members": [{ "model": MODEL }] } },
        "llm": {
            "insecure_transport": { "accept": "plaintext", "reason": "loopback scripted upstream" }
        },
        "rate_card": rate_card(),
        "per_request_fee": 0
    });
    let providers = json!({
        "mock": { "protocol": "openai", "base_url": upstream.base_url(), "error_map": {} }
    });
    write_yaml(&dir.join("config.yaml"), &config);
    write_yaml(&dir.join("providers.yaml"), &providers);
    (config, providers)
}

/// `document` as the plain block YAML an operator authors (a boot refuses a whole-document flow
/// map, BUSBAR-9007): a map is a block, any other value its JSON text (a flow value YAML reads).
fn block_yaml(document: &Value, indent: usize, out: &mut String) {
    let Some(map) = document.as_object() else {
        out.push_str(&document.to_string());
        return;
    };
    for (key, value) in map.iter() {
        out.push_str(&" ".repeat(indent));
        out.push_str(key);
        match value.as_object() {
            Some(inner) if !inner.is_empty() => {
                out.push_str(":\n");
                block_yaml(value, indent + 2, out);
            }
            _ => {
                out.push_str(": ");
                out.push_str(&value.to_string());
                out.push('\n');
            }
        }
    }
}

fn write_yaml(path: &Path, document: &Value) {
    let mut text = String::new();
    block_yaml(document, 0, &mut text);
    std::fs::write(path, text).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

/// The fixture's own probe interval: what the provider's `health.interval_secs` says.
fn probe_interval(config: &Value) -> Duration {
    Duration::from_secs(
        config["providers"]["mock"]["health"]["interval_secs"]
            .as_u64()
            .expect("the fixture states its probe interval"),
    )
}

/// The node's process, stopped (and its log printed on a failure) when the test ends.
struct Node {
    child: std::process::Child,
    log: std::path::PathBuf,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!(
                "--- the node's log:\n{}",
                std::fs::read_to_string(&self.log).unwrap_or_default()
            );
        }
    }
}

fn healthz(data: u16) -> Reply {
    send(data, "GET", "/healthz", &[], b"")
}

fn operator(admin: u16, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
    let authorization = bearer(ADMIN_TOKEN);
    let mut all = vec![
        ("Authorization", authorization.as_str()),
        ("Content-Type", "application/json"),
    ];
    all.extend_from_slice(headers);
    send(admin, method, path, &all, body)
}

fn readyz(port: u16) -> Reply {
    send(port, "GET", "/readyz", &[], b"")
}

/// `/readyz` on the data and the admin listener: a node that serves reports ready on both
/// (docs/observability.md "/livez and /readyz"; docs/operations.md: "200 ok" or "503 not ready").
fn assert_ready_on_both(data: u16, admin: u16, status: u16, body: &str, why: &str) {
    for (listener, port) in [("data", data), ("admin", admin)] {
        let reply = readyz(port);
        assert_eq!(
            (reply.status, reply.text().as_str()),
            (status, body),
            "{why}: /readyz on the {listener} listener"
        );
    }
}

/// `path` on `port` until it answers `status` with `body`, within [`WAIT`]; the last answer
/// otherwise.
fn probe_becomes(port: u16, path: &str, status: u16, body: &str, why: &str) {
    let deadline = Instant::now() + WAIT;
    loop {
        let reply = send(port, "GET", path, &[], b"");
        if reply.status == status && reply.text() == body {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{why}: {path} answered {} {:?}, not {status} {body:?}",
            reply.status,
            reply.text()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// `/healthz` until it answers `status` with `body`, within [`WAIT`]; the last answer otherwise.
fn healthz_becomes(data: u16, status: u16, body: &str, why: &str) {
    probe_becomes(data, "/healthz", status, body, why);
}

#[test]
fn e2e_health_after_apply_is_200_and_503_only_while_the_upstream_is_down() {
    let upstream = Upstream::start(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-e2e-health-after-apply-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let (config, providers) = deployment(&dir, data, admin, &upstream);
    let interval = probe_interval(&config);

    let log = dir.join("node.log");
    let out = std::fs::File::create(&log).expect("the node's log");
    let mut node = Node {
        child: Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .env_remove("BUSBAR_PROVIDERS")
            .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
            .env("MOCK_KEY", "k")
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(out.try_clone().expect("the node's log, twice"))
            .stderr(out)
            .spawn()
            .expect("spawn busbar"),
        log: log.clone(),
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    while !(common::boot::log_shows_data_and_admin_listening(
        &std::fs::read_to_string(&log).unwrap_or_default(),
    ) && common::boot::healthz_answers(data))
    {
        assert!(
            node.child.try_wait().expect("try_wait").is_none(),
            "busbar exited before serving"
        );
        assert!(Instant::now() < deadline, "busbar never served");
        std::thread::sleep(Duration::from_millis(50));
    }
    let booted = healthz(data);
    assert_eq!(
        (booted.status, booted.text().as_str()),
        (200, "ok"),
        "the booted node is healthy"
    );
    assert_ready_on_both(data, admin, 200, "ok", "the booted node serves");

    // The operator applies the unchanged configuration, as the Console does (proof_control).
    let current = operator(admin, "GET", "/api/v1/admin/config", &[], b"");
    assert_eq!(current.status, 200, "the config reads: {}", current.text());
    let etag = current.header("etag").map(str::to_owned);
    let if_match: Vec<(&str, &str)> = etag.iter().map(|e| ("If-Match", e.as_str())).collect();
    let body = json!({ "config": config, "providers": providers }).to_string();
    let applied = operator(
        admin,
        "POST",
        "/api/v1/admin/config/apply",
        &if_match,
        body.as_bytes(),
    );
    assert_eq!(
        applied.status,
        200,
        "the unchanged config applies: {}",
        applied.text()
    );
    assert_eq!(
        applied.json()["applied"].as_bool(),
        Some(true),
        "the engine applied it: {}",
        applied.text()
    );

    // No data request in between: health is the applied generation's own, at once and after one
    // probe interval.
    let at_once = healthz(data);
    assert_eq!(
        (at_once.status, at_once.text().as_str()),
        (200, "ok"),
        "/healthz right after the apply, upstream reachable"
    );
    assert_ready_on_both(
        data,
        admin,
        200,
        "ok",
        "right after the apply, upstream reachable",
    );
    std::thread::sleep(interval);
    let after_probe = healthz(data);
    assert_eq!(
        (after_probe.status, after_probe.text().as_str()),
        (200, "ok"),
        "/healthz one probe interval after the apply, upstream reachable"
    );
    assert_ready_on_both(
        data,
        admin,
        200,
        "ok",
        "one probe interval after the apply, upstream reachable",
    );

    // The documented outage answer stays: the upstream down, the probes see it.
    let port = upstream.stop();
    healthz_becomes(
        data,
        503,
        OUTAGE_BODY,
        "the upstream is down after the apply",
    );
    // No lane usable: readiness closes too (docs/operations.md: an upstream outage can make
    // /readyz return 503 while the process is healthy).
    probe_becomes(
        data,
        "/readyz",
        503,
        "not ready",
        "the upstream is down: data readiness",
    );

    // The upstream back: the next probe makes the lane usable again.
    let upstream = Upstream::start(port);
    healthz_becomes(data, 200, "ok", "the upstream is back after the apply");
    probe_becomes(
        data,
        "/readyz",
        200,
        "ok",
        "the upstream is back: data readiness",
    );
    probe_becomes(
        admin,
        "/readyz",
        200,
        "ok",
        "the upstream is back: admin readiness",
    );

    drop(node);
    drop(upstream);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The documented outage answer with no apply at all: the booted node's probes see the upstream
/// go down (503 "no usable lanes") and come back (200), with no data request in between.
#[test]
fn e2e_health_without_an_apply_is_503_only_while_the_upstream_is_down() {
    let upstream = Upstream::start(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-e2e-health-no-apply-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let _ = deployment(&dir, data, admin, &upstream);

    let log = dir.join("node.log");
    let out = std::fs::File::create(&log).expect("the node's log");
    let mut node = Node {
        child: Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .env_remove("BUSBAR_PROVIDERS")
            .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
            .env("MOCK_KEY", "k")
            .stdin(Stdio::null())
            .stdout(out.try_clone().expect("the node's log, twice"))
            .stderr(out)
            .spawn()
            .expect("spawn busbar"),
        log: log.clone(),
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    while !(common::boot::log_shows_data_and_admin_listening(
        &std::fs::read_to_string(&log).unwrap_or_default(),
    ) && common::boot::healthz_answers(data))
    {
        assert!(
            node.child.try_wait().expect("try_wait").is_none(),
            "busbar exited before serving"
        );
        assert!(Instant::now() < deadline, "busbar never served");
        std::thread::sleep(Duration::from_millis(50));
    }

    let port = upstream.stop();
    healthz_becomes(data, 503, OUTAGE_BODY, "the upstream is down, no apply");
    let upstream = Upstream::start(port);
    healthz_becomes(data, 200, "ok", "the upstream is back, no apply");

    drop(node);
    drop(upstream);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A node serving only the decisions plane (no `llm` block, no root model): one decisions model
/// over a keyed provider on a reachable loopback upstream, no `health:` block (so never probed),
/// and no data request at all. Its seat's breaker suppresses nothing, so the node is healthy and
/// ready (NEEDS 893: it answered 503 "no usable lanes" for the whole boot). Health is judged from
/// every plane's seat alike, never from LLM lanes (ONE-PATH).
#[cfg(linked_section_decisions)]
#[test]
fn e2e_health_of_a_decisions_only_node_is_200_while_its_seat_is_usable() {
    let upstream = Upstream::start(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-e2e-health-decisions-only-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    let (data, admin, decisions) = (
        common::boot::free_port(),
        common::boot::free_port(),
        common::boot::free_port(),
    );
    let signing = common::chat_spend::signing_key(&dir);
    let config = json!({
        "config_version": 1,
        "listen": format!("127.0.0.1:{data}"),
        "admin_listen": format!("127.0.0.1:{admin}"),
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "loopback test node" },
        "admin_listen_insecure_transport": { "accept": ["plaintext"], "reason": "loopback test node" },
        "admin_require_mtls": false,
        "store": { "module": "memory" },
        "public_url": format!("http://127.0.0.1:{data}"),
        "identity-providers": {
            "admin-tokens": { "module": "admin-tokens", "settings": { "sha256": ADMIN_TOKEN_SHA256 } }
        },
        "auth": {
            "chain": ["keys"],
            "signing_key": { "file": signing.display().to_string() },
            "admin_auth": ["admin-tokens"]
        },
        "providers": {
            "relay": { "api_key": { "env": "RELAY_KEY" }, "auth": "bearer" }
        },
        "decisions": {
            "ingress": { "listen": format!("127.0.0.1:{decisions}") },
            "insecure_transport": { "accept": "plaintext", "reason": "loopback scripted upstream" },
            "catalog": {
                "jev-1": {
                    "description": "Busbar health test fixture (not a provider model)",
                    "release_date": "2026-11-09"
                }
            },
            "models": { "jev-1": { "provider": "relay" } },
            "rate_card": {
                "jev-1": {
                    "units": { "decision": 1, "request": 0, "input_tokens": 0, "output_tokens": 0 }
                }
            }
        }
    });
    let providers = json!({
        "relay": { "protocol": "jev", "base_url": upstream.base_url() }
    });
    write_yaml(&dir.join("config.yaml"), &config);
    write_yaml(&dir.join("providers.yaml"), &providers);

    let log = dir.join("node.log");
    let out = std::fs::File::create(&log).expect("the node's log");
    let mut node = Node {
        child: Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .env_remove("BUSBAR_PROVIDERS")
            .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
            .env("RELAY_KEY", "k")
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(out.try_clone().expect("the node's log, twice"))
            .stderr(out)
            .spawn()
            .expect("spawn busbar"),
        log: log.clone(),
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    while !common::boot::log_shows_data_and_admin_listening(
        &std::fs::read_to_string(&log).unwrap_or_default(),
    ) {
        assert!(
            node.child.try_wait().expect("try_wait").is_none(),
            "busbar exited before serving"
        );
        assert!(Instant::now() < deadline, "busbar never listened");
        std::thread::sleep(Duration::from_millis(50));
    }

    healthz_becomes(
        data,
        200,
        "ok",
        "a decisions-only node whose seat is usable, with no data request",
    );
    assert_ready_on_both(
        data,
        admin,
        200,
        "ok",
        "a decisions-only node whose seat is usable",
    );

    drop(node);
    drop(upstream);
    let _ = std::fs::remove_dir_all(&dir);
}
