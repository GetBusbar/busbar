// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE EXPORT IMAGES, DRIVEN THROUGH THE SHIPPED BINARY (OWED-095 batch P095-43, G:176, G:186):
//! the request-log-webhook and prometheus export images are dropped in, signed and staged from the
//! variable a runner names each by (`scripts/test-libs.sh`: `export-webhook`, `export-prometheus`).
//! An unset variable is a failure naming it: never a skip.

#![cfg(unix)]
#![cfg(linked_section_pools)]

mod common;
mod e2e_support;

use busbar_contract::json::json;
use e2e_support::{bearer, chat_answer, send, Deployment, Node, Reply, Scripted};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The variable a runner names the dropped-in webhook export image by.
const WEBHOOK_IMAGE: &str = "BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB";

/// The variable a runner names the dropped-in prometheus image by (`scripts/test-libs.sh` row).
const PROMETHEUS_IMAGE: &str = "BUSBAR_TEST_EXPORT_PROMETHEUS_CDYLIB";

/// The image `variable` names. Unset is this test's failure, never a skip: the default
/// distribution links no exporter, so the image is the only way the sink exists.
fn image(variable: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| {
        panic!("{variable} is unset: it names the export image under test (. scripts/test-libs.sh && test_libs); this test never skips")
    }));
    assert!(
        path.is_absolute() && path.is_file(),
        "{variable} names an existing absolute image: {}",
        path.display()
    );
    path
}

/// A scratch directory holding `plugins/`.
fn scratch(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-export-images-{tag}-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(dir.join("plugins")).expect("the scratch directory");
    dir
}

/// Stage the image `variable` names under `dir/plugins`, signed under the fixture publisher as
/// `e2e_support::Deployment::staged_image` stages it.
fn stage(dir: &Path, kind: &str, variable: &str) {
    let library = image(variable);
    let manifest =
        common::plugins::native_manifest(kind, &library, common::plugins::FIXTURE_PUBLISHER);
    let name = manifest.name.clone();
    let bytes = std::fs::read(&library).expect("the image reads");
    let archive = common::plugins::signed(
        &common::credentials::harness_release_key(),
        manifest,
        &bytes,
    );
    std::fs::write(dir.join("plugins").join(format!("{name}.tar.gz")), archive)
        .expect("stage the signed archive");
}

/// An unstamped 1.5.5 `config.yaml` (and its catalog) with `extra` appended: the shape a 1.5.5
/// operator's file has, which boot and `--validate` migrate in memory. `plugins:` admits the staged
/// images (1.6.0 ships the former built-in exporters as installed plugins).
fn write_1_5_5(dir: &Path, data: u16, extra: &str) {
    std::fs::write(
        dir.join("providers.yaml"),
        include_str!("fixtures/mock_provider.yaml"),
    )
    .expect("write providers.yaml");
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "listen: \"127.0.0.1:{data}\"\nstore: {{module: memory}}\nplugins: {}\n\
             providers:\n  mock:\n    api_key: {{ env: MOCK_KEY }}\nmodels:\n  test-model:\n    \
             provider: mock\nauth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {{ allowed_pools: [\"*\"] }}\n{extra}",
            common::plugins::trusted_config_document(&dir.join("plugins"))
        ),
    )
    .expect("write config.yaml");
}

fn busbar(dir: &Path) -> Command {
    let mut command = Command::new(common::boot::exe());
    command
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env("MOCK_KEY", "x")
        .env("RUST_LOG", "info")
        .stdin(Stdio::null());
    command
}

fn said(out: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// G:186. `--validate` lists the request-log-webhook export image's settings refusal
/// (`delivery_timeout_secs: 0`) with the limits' refusals, one line each, the limits' first. A zero
/// `max_inflight_deliveries` is no refusal: the image converts it to the 1 it effectively was.
#[test]
fn validate_orders_a_webhook_sinks_refusals_among_the_limits_as_before() {
    let dir = scratch("webhook-order");
    stage(&dir, "export", WEBHOOK_IMAGE);
    write_1_5_5(
        &dir,
        common::boot::free_port(),
        "limits:\n  upstream_request_timeout_secs: 0\n  max_honored_retry_after_secs: 0\n\
         export:\n  hook: { module: request-log-webhook, settings: { url: \"https://siem.example/in\", \
         max_inflight_deliveries: 0, delivery_timeout_secs: 0 } }\n",
    );
    let out = busbar(&dir)
        .arg("--validate")
        .output()
        .expect("run busbar --validate");
    let stderr = said(&out);
    assert!(
        !out.status.success(),
        "the config fails validation: {}",
        said(&out)
    );
    let refusal: Vec<&str> = stderr
        .lines()
        .skip_while(|l| !l.contains("config validation failed"))
        .skip(1)
        .take_while(|l| l.starts_with("  - "))
        .collect();
    let order = [
        ("limits.upstream_request_timeout_secs", None),
        ("limits.max_honored_retry_after_secs", None),
        ("export.hook", Some("delivery_timeout_secs")),
    ];
    assert_eq!(
        refusal.len(),
        order.len(),
        "one line per refusal, the three boot refuses: a zero `max_inflight_deliveries` is not one, the image converts it to the 1 it effectively was: {refusal:#?}\n{}",
        said(&out)
    );
    for (line, (path, setting)) in refusal.iter().zip(order) {
        assert!(
            line.contains(path) && setting.is_none_or(|s| line.contains(s)),
            "1.5.5's order is {order:?}; got {refusal:#?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The LLM deployment these tests serve: one keyless OpenAI provider at the loopback `upstream`
/// (a credential is never presented over plaintext), its reasoned plaintext acceptance, the model
/// `test-model` and the pool `e2e` over it, and `block` (more keys of `pools:`, indented two spaces).
fn served(tag: &str, upstream: &Scripted, block: &str) -> Deployment {
    Deployment::new(tag)
        .keyless_provider("mock", "openai", &upstream.url(""))
        .section(&format!(
            "pools:\n  models:\n    test-model:\n      provider: mock\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             e2e:\n    members:\n      - {{ model: test-model }}\n{block}"
        ))
}

/// One minted key that reaches every pool.
fn key(node: &Node, name: &str) -> String {
    node.mint(&json!({ "name": name, "allowed_pools": ["*"] }))
        .token
}

/// The prometheus sink as an operator configures it (operations.md: the data listener's `/metrics`
/// exists only when a Prometheus export is configured).
const SCRAPE_SINK: &str = "  metrics: { module: prometheus, settings: { buffer_seconds: 60 } }\n";

/// The exposition content type of both scrape paths.
const EXPOSITION: &str = "text/plain; version=0.0.4";

/// A node with the prometheus image dropped in as the release's own (only a first-party image is
/// granted the host recorder `/metrics` renders) and the scrape sink configured.
fn prometheus_node(tag: &str, upstream: &Scripted) -> Node {
    image(PROMETHEUS_IMAGE);
    served(tag, upstream, "")
        .staged_release_image("export", PROMETHEUS_IMAGE)
        .section(&format!("export:\n{SCRAPE_SINK}"))
        .boot()
}

fn scrape(node: &Node, path: &str, token: &str) -> Reply {
    let authorization = bearer(token);
    send(
        node.data,
        "GET",
        path,
        &[("Authorization", authorization.as_str())],
        &[],
    )
}

/// The scrape of `path` once the sink's registry has its first snapshot (until then it is 503).
fn settled(node: &Node, path: &str, token: &str) -> Reply {
    let deadline = Instant::now() + e2e_support::WAIT;
    loop {
        let reply = scrape(node, path, token);
        if reply.status != 503 {
            return reply;
        }
        assert!(
            Instant::now() < deadline,
            "GET {path} never left 503: {}",
            reply.text()
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// G:176. A reload that removes the scrape sink keeps `/metrics/hooks` and drops `/metrics`, as
/// 1.5.5 did; a reload that names a scrape sink again serves `/metrics` again. The export is the
/// dropped-in prometheus image.
#[test]
fn a_reload_that_removes_the_scrape_sink_keeps_metrics_hooks_and_drops_metrics_as_1_5_5_did() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = prometheus_node("metrics-reload", &upstream);
    let token = key(&node, "metrics-reload");
    let exposition = |reply: &Reply, path: &str| {
        assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
        assert!(
            reply
                .header("content-type")
                .is_some_and(|value| value.starts_with(EXPOSITION)),
            "GET {path} is the exposition: {:?}",
            reply.header("content-type")
        );
    };
    exposition(&settled(&node, "/metrics", &token), "/metrics");
    exposition(&settled(&node, "/metrics/hooks", &token), "/metrics/hooks");

    let reload = |what: &str| {
        let reply = node.operator("POST", "/api/v1/admin/config/reload", None);
        assert!(
            reply.status < 300,
            "the reload {what} applies: {} {}",
            reply.status,
            reply.text()
        );
        assert!(
            !reply.text().contains("/metrics"),
            "no scrape path awaits a restart after the reload {what}: {}",
            reply.text()
        );
    };
    let config = std::fs::read_to_string(node.config_path()).expect("the booted config");
    let without = config.replace(&format!("export:\n{SCRAPE_SINK}"), "");
    assert_ne!(without, config, "the fixture names the export block");
    std::fs::write(node.config_path(), &without).expect("write the config without the sink");
    reload("that removes the scrape sink");
    let metrics = scrape(&node, "/metrics", &token);
    assert_eq!(
        metrics.status,
        404,
        "/metrics followed the configuration in 1.5.5: removed, it is not found: {}",
        metrics.text()
    );
    exposition(&scrape(&node, "/metrics/hooks", &token), "/metrics/hooks");

    std::fs::write(
        node.config_path(),
        config.replace(
            "  metrics: { module: prometheus",
            "  metrics2: { module: prometheus",
        ),
    )
    .expect("write the config naming a scrape sink again");
    reload("that names a scrape sink again");
    let metrics = settled(&node, "/metrics", &token);
    exposition(&metrics, "/metrics");
    assert!(metrics.text().contains("# TYPE "), "{}", metrics.text());
}
