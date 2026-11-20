// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A 1.5.5 CONFIG WHOSE EXPORT SINKS READ THEIR SETTINGS FROM THE ENVIRONMENT (PROOF-093 E:45),
//! driven through the shipped binary. Taken from P095-43's `export_images.rs` (dbac18e14e, red in
//! job 71382) as its own target so the regression it proves lands without that file's other rows,
//! which wait on their own fix cards. The export images are dropped in from the variables a runner
//! names them by (`scripts/test-libs.sh`: `export-otlp`, `export-webhook`). An unset variable is a
//! failure naming it: never a skip.

#![cfg(unix)]
#![cfg(linked_section_pools)]

mod common;
mod e2e_support;

use e2e_support::send;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The variables a runner names the dropped-in export images by (`scripts/test-libs.sh` rows).
const OTLP_IMAGE: &str = "BUSBAR_TEST_EXPORT_OTLP_CDYLIB";
const WEBHOOK_IMAGE: &str = "BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB";

/// How long the collector is waited on: delivery is off the request path, batched.
const HEARD: Duration = Duration::from_secs(30);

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

/// The spans the collector has decoded so far (each request checked to be the canonical OTLP
/// encoding of an `ExportTraceServiceRequest`).
fn heard(seen: &common::otlp::Received) -> Vec<opentelemetry_proto::tonic::trace::v1::Span> {
    common::otlp::spans(&common::otlp::requests(seen, None))
}

/// A process the test started itself (a 1.5.5-shaped deployment the e2e harness does not write),
/// stopped when the test ends.
struct Reap(Child, PathBuf);
impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        if std::thread::panicking() {
            eprintln!(
                "--- the node's log:\n{}",
                std::fs::read_to_string(&self.1).unwrap_or_default()
            );
        }
    }
}

/// A scratch directory holding `plugins/`.
fn scratch(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-export-env-secrets-{tag}-{}-{}-{}",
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

const OTLP_URL: &str = "BUSBAR_T_OTLP_URL";
const HOOK_URL: &str = "BUSBAR_T_HOOK_URL";
const HOOK_TOKEN: &str = "BUSBAR_T_HOOK_TOKEN";

/// The refusal a secret reference meets in a field its plugin did not declare reference-capable.
const UNDECLARED: &str = "did not declare it as a secret";

/// The refusal `--validate` gave when it resolved the export settings before any secret instance
/// was open (the regression this file proves gone).
const UNOPENED: &str = "no secret instance is open yet";

/// E:45. A 1.5.5 config whose export sinks read secrets from the environment (the OTLP `url`, the
/// webhook's `url` and `auth_header.value`, each `{ env: … }` as 1.5.5 wrote them) validates, boots
/// and serves, and the collector the environment named hears the spans. The 1.6.0 additions an
/// operator makes are the explicit anonymous chain (BUSBAR-8014: 1.5.5 ran a config with no `auth:`
/// as an open relay) and the reasoned plaintext acceptance on the loopback collector (BUSBAR-3160).
#[test]
fn a_1_5_5_config_reading_export_secrets_from_the_environment_boots_and_serves() {
    let dir = scratch("env-secrets");
    stage(&dir, "export", OTLP_IMAGE);
    stage(&dir, "export", WEBHOOK_IMAGE);
    let data = common::boot::free_port();
    let (collector, seen) = common::otlp::collector();
    write_1_5_5(
        &dir,
        data,
        &format!(
            "export:\n  trace:\n    module: otlp\n    settings:\n      url: {{ env: {OTLP_URL} }}\n    \
             insecure_transport: {{ accept: plaintext, reason: \"loopback test collector\" }}\n  \
             hook:\n    module: request-log-webhook\n    settings:\n      url: {{ env: {HOOK_URL} }}\n      \
             auth_header: {{ name: Authorization, value: {{ env: {HOOK_TOKEN} }} }}\n"
        ),
    );
    let with_env = |mut command: Command| {
        command
            .env(OTLP_URL, format!("http://127.0.0.1:{collector}/v1/traces"))
            .env(HOOK_URL, "https://siem.example/in")
            .env(HOOK_TOKEN, "Bearer upgrade-token");
        command
    };
    let out = with_env(busbar(&dir))
        .arg("--validate")
        .output()
        .expect("run busbar --validate");
    let text = said(&out);
    assert!(
        !text.contains(UNDECLARED),
        "a 1.5.5 `{{env: …}}` export field is refused as undeclared:\n{text}"
    );
    assert!(
        !text.contains(UNOPENED),
        "--validate resolved an export reference before its secret instance opened:\n{text}"
    );
    assert!(
        out.status.success(),
        "--validate refuses the 1.5.5 config ({}):\n{text}",
        out.status
    );
    assert!(
        !text.contains("upgrade-token"),
        "the webhook's secret never reaches --validate's output"
    );

    let log_path = dir.join("node.log");
    let log = std::fs::File::create(&log_path).expect("the node's log");
    let mut command = with_env(busbar(&dir));
    command
        .stdout(log.try_clone().expect("the node's log, twice"))
        .stderr(log);
    let mut child = Reap(command.spawn().expect("spawn busbar"), log_path.clone());
    let read_log = || std::fs::read_to_string(&log_path).unwrap_or_default();
    let deadline = Instant::now() + Duration::from_secs(60);
    while !common::boot::healthz_answers(data) {
        if let Some(status) = child.0.try_wait().expect("try_wait") {
            panic!("busbar exited ({status}) before serving a 1.5.5 config");
        }
        assert!(Instant::now() < deadline, "busbar never served");
        std::thread::sleep(Duration::from_millis(50));
    }
    let body =
        br#"{"model":"test-model","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}"#;
    for _ in 0..3 {
        let _ = send(
            data,
            "POST",
            "/v1/messages",
            &[("Content-Type", "application/json")],
            body,
        );
    }
    let deadline = Instant::now() + HEARD;
    while heard(&seen).is_empty() {
        assert!(
            Instant::now() < deadline,
            "the collector the environment named received no span in {HEARD:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        child.0.try_wait().expect("try_wait").is_none(),
        "busbar stopped"
    );
    let log = read_log();
    assert!(
        !log.contains(UNDECLARED),
        "the boot refused an `{{env: …}}` export field:\n{log}"
    );
    assert!(
        !log.contains(UNOPENED),
        "the boot resolved an export reference before its secret instance opened:\n{log}"
    );
    assert!(
        !log.contains("upgrade-token"),
        "the webhook's secret never reaches the log"
    );
    drop(child);
    let _ = std::fs::remove_dir_all(&dir);
}
