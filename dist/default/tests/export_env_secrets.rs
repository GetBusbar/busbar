// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A 1.5.5 CONFIG WHOSE EXPORT SINKS READ THEIR SETTINGS FROM THE ENVIRONMENT (PROOF-093 E:45),
//! driven through the shipped binary. Taken from P095-43's `export_images.rs` (dbac18e14e, red in
//! job 71382) as its own target so the regression it proves lands without that file's other rows,
//! which wait on their own fix cards. The export images are dropped in from the variables a runner
//! names them by (`busbar-ci-checks test-libs`: `export-otlp`, `export-webhook`). An unset variable is a
//! failure naming it: never a skip. The same holds for a 1.5.5 HOOK whose settings read the
//! environment (UPG-HOOK-WRITEBACK; the `webrequest` image, `busbar-ci-checks test-libs` row `webrequest`).

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;
use crate::e2e_support;

use e2e_support::send;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The variables a runner names the dropped-in export images by (`busbar-ci-checks test-libs` rows).
const OTLP_IMAGE: &str = "BUSBAR_TEST_EXPORT_OTLP_CDYLIB";
const WEBHOOK_IMAGE: &str = "BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB";

/// How long the collector is waited on: delivery is off the request path, batched.
const HEARD: Duration = Duration::from_secs(30);

/// The image `variable` names. Unset is this test's failure, never a skip: the default
/// distribution links no exporter, so the image is the only way the sink exists.
fn image(variable: &str) -> PathBuf {
    crate::common::needs_dropped_in_plugins(variable);
    let path = PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| {
        panic!("{variable} is unset: it names the export image under test (busbar-ci-checks test-libs); this test never skips")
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

/// An unstamped 1.5.5 `config.yaml` (and its catalog `providers`, naming `mock`) with `extra`
/// appended: the shape a 1.5.5 operator's file has, which boot and `--validate` migrate in memory.
/// `plugins:` admits the staged images (1.6.0 ships the former built-in exporters and hooks as
/// installed plugins).
fn write_1_5_5(dir: &Path, data: u16, providers: &str, extra: &str) {
    let admin = common::boot::free_port();
    std::fs::write(dir.join("providers.yaml"), providers).expect("write providers.yaml");
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "listen: \"127.0.0.1:{data}\"\nstore: {{module: memory}}\nplugins: {}\n\
             providers:\n  mock:\n    api_key: {{ env: MOCK_KEY }}\n    allow_private: true\nmodels:\n  test-model:\n    \
             provider: mock\nadmin_listen: \"127.0.0.1:{admin}\"\nadmin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}\nadmin_require_mtls: false\nidentity-providers:\n  admin-tokens:\n    module: admin-tokens\n    token: {{ env: BUSBAR_ADMIN_TOKEN }}\nauth:\n  chain: [anonymous]\n  admin_auth: [admin-tokens]\n  role_bindings:\n    anonymous:\n      \"*\": {{ allowed_pools: [\"*\"] }}\n{extra}",
            common::plugins::trusted_config_document(&dir.join("plugins"))
        ),
    )
    .expect("write config.yaml");
    let _ = common::boot::migrate(&dir.join("config.yaml"));
}

fn busbar(dir: &Path) -> Command {
    let mut command = Command::new(common::boot::exe());
    command
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env("MOCK_KEY", "x")
        .env("BUSBAR_ADMIN_TOKEN", "export-secrets-test-admin-token")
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

/// Spawn `command` logging to `log_path` and wait until the node answers `/healthz` on `data` (the
/// converting first boot upgrades the file and re-executes before it serves).
fn serving(mut command: Command, log_path: &Path, data: u16) -> Reap {
    let log = std::fs::File::create(log_path).expect("the node's log");
    command
        .stdout(log.try_clone().expect("the node's log, twice"))
        .stderr(log);
    let mut child = Reap(command.spawn().expect("spawn busbar"), log_path.to_owned());
    let deadline = Instant::now() + Duration::from_secs(60);
    while !common::boot::healthz_answers(data) {
        if let Some(status) = child.0.try_wait().expect("try_wait") {
            panic!("busbar exited ({status}) before serving a 1.5.5 config");
        }
        assert!(Instant::now() < deadline, "busbar never served");
        std::thread::sleep(Duration::from_millis(50));
    }
    child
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
        include_str!("fixtures/mock_provider.yaml"),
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
    let mut child = serving(with_env(busbar(&dir)), &log_path, data);
    let read_log = || std::fs::read_to_string(&log_path).unwrap_or_default();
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

const GATE_URL: &str = "BUSBAR_T_GATE_URL";

/// UPG-HOOK-WRITEBACK. A 1.5.5 config whose gate hook (`webrequest`) reads its `url` from the
/// environment (`{ env: … }` as 1.5.5 wrote it), attached to every pool by the `pools:` section's
/// `hooks:` list, validates, upgrades on its first boot and serves a request through the gate. The
/// upgraded `config.yaml` keeps the reference as the operator wrote it and never the value it
/// resolved to. The 1.6.0 additions an operator makes are those of the export case above.
#[test]
fn a_1_5_5_config_reading_a_hook_setting_from_the_environment_upgrades_and_serves_through_it() {
    use busbar_contract::yaml::prelude::{Value, ValueExt as _};
    use e2e_support::{abstain, chat_answer, Scripted, CHAT, WEBREQUEST_HOOK_IMAGE};

    let dir = scratch("hook-env");
    stage(&dir, "hook", WEBREQUEST_HOOK_IMAGE);
    let data = common::boot::free_port();
    let upstream = Scripted::start(200, &chat_answer(3, 2));
    let gate = Scripted::start(200, &abstain());
    let gate_url = gate.url("/decide");
    write_1_5_5(
        &dir,
        data,
        &format!(
            "mock:\n  protocol: openai\n  base_url: \"{}\"\n",
            upstream.url("")
        ),
        &format!(
            "pools:\n  hooks: [gate]\n  e2e:\n    members:\n      - {{ model: test-model }}\n\
             hooks:\n  gate:\n    module: webrequest\n    kind: gate\n    prompt: ro\n    \
             timeout_ms: 2000\n    on_error: reject\n    settings:\n      url: {{ env: {GATE_URL} }}\n    \
             insecure_transport: {{ accept: plaintext, reason: \"loopback test gate\" }}\n"
        ),
    );
    let out = busbar(&dir)
        .env(GATE_URL, &gate_url)
        .arg("--validate")
        .output()
        .expect("run busbar --validate");
    let text = said(&out);
    assert!(
        out.status.success(),
        "--validate refuses the 1.5.5 config with an `{{env: …}}` hook setting ({}):\n{text}",
        out.status
    );

    let log_path = dir.join("node.log");
    let mut command = busbar(&dir);
    command.env(GATE_URL, &gate_url);
    let child = serving(command, &log_path, data);
    let served = send(
        data,
        "POST",
        "/v1/chat/completions",
        &[("Content-Type", "application/json")],
        CHAT,
    );
    assert_eq!(
        served.status,
        200,
        "the upgraded node serves the pool through its gate: {}",
        served.text()
    );
    assert!(
        gate.posts("/decide") >= 1,
        "the request was served without asking the gate the environment named"
    );
    assert_eq!(
        upstream.posts("chat/completions"),
        1,
        "the request served through the gate reached the provider once"
    );

    let upgraded = std::fs::read_to_string(dir.join("config.yaml")).expect("config.yaml");
    let doc: Value = busbar_contract::yaml::from_str(&upgraded).expect("the upgraded YAML");
    let url = doc.at("hooks").at("gate").at("settings").at("url");
    assert!(
        doc.get("config_version").is_some() && url.is_mapping() && upgraded.contains(GATE_URL),
        "the upgraded file is stamped and keeps the hook's `url` as the reference the operator \
         wrote:\n{upgraded}"
    );
    assert!(
        !upgraded.contains(&gate_url),
        "the upgraded file never holds the value the hook's reference resolved to:\n{upgraded}"
    );
    drop(child);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An unstamped 1.5.5 `config.yaml` exactly as a 1.5.5 operator wrote it: no `auth:` block (1.5.5
/// ran that as an open relay) and no 1.6 acceptance for the loopback catalog entry. The staged
/// images are admitted by `plugins:` (1.6.0 ships the former built-in exporters and hooks as
/// installed plugins).
fn write_1_5_5_unedited(dir: &Path, data: u16, extra: &str) {
    let admin = common::boot::free_port();
    std::fs::write(
        dir.join("providers.yaml"),
        include_str!("fixtures/mock_provider.yaml"),
    )
    .expect("write providers.yaml");
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "listen: \"127.0.0.1:{data}\"\nstore: {{module: memory}}\nplugins: {}\n\
             providers:\n  mock:\n    api_key: {{ env: MOCK_KEY }}\n    allow_private: true\nmodels:\n  test-model:\n    \
             provider: mock\nadmin_listen: \"127.0.0.1:{admin}\"\n{extra}",
            common::plugins::trusted_config_document(&dir.join("plugins"))
        ),
    )
    .expect("write config.yaml");
    let _ = common::boot::migrate(&dir.join("config.yaml"));
}

/// What the upgraded `config.yaml` must show for a node that booted from unedited 1.5.5 text: it
/// is stamped, carries the open chain the upgrade wrote, keeps `reference` as the operator wrote
/// it, and never holds the value that reference resolved to.
fn assert_upgraded_keeping(dir: &Path, reference: &str, resolved: &str) {
    use busbar_contract::yaml::prelude::{Value, ValueExt as _};
    let upgraded = std::fs::read_to_string(dir.join("config.yaml")).expect("config.yaml");
    let doc: Value = busbar_contract::yaml::from_str(&upgraded).expect("the upgraded YAML");
    assert!(
        doc.get("config_version").is_some() && upgraded.contains(reference),
        "the upgraded file is stamped and keeps `{reference}` as written:\n{upgraded}"
    );
    assert!(
        doc.at("auth").at("chain").is_sequence(),
        "the upgrade wrote the explicit chain 1.5.5 implied:\n{upgraded}"
    );
    assert!(
        !upgraded.contains(resolved),
        "the upgraded file never holds the value a reference resolved to:\n{upgraded}"
    );
}

/// MIG-155-SHAPES, the exporter shape: UNEDITED 1.5.5 text (no `auth:` block, no acceptance on the
/// catalog entry) whose export sink reads its `url` and header from the environment validates and
/// boots migrated, and the references stay as written.
#[test]
fn an_unedited_1_5_5_exporter_with_env_settings_validates_and_boots_migrated() {
    let dir = scratch("unedited-export");
    stage(&dir, "export", WEBHOOK_IMAGE);
    let data = common::boot::free_port();
    write_1_5_5_unedited(
        &dir,
        data,
        &format!(
            "export:\n  hook:\n    module: request-log-webhook\n    settings:\n      \
             url: {{ env: {HOOK_URL} }}\n      \
             auth_header: {{ name: Authorization, value: {{ env: {HOOK_TOKEN} }} }}\n"
        ),
    );
    let with_env = |mut command: Command| {
        command
            .env(HOOK_URL, "https://siem.example/in")
            .env(HOOK_TOKEN, "Bearer unedited-token");
        command
    };
    let out = with_env(busbar(&dir))
        .arg("--validate")
        .output()
        .expect("run busbar --validate");
    assert!(
        out.status.success(),
        "--validate refuses the unedited 1.5.5 exporter config ({}):\n{}",
        out.status,
        said(&out)
    );
    let log_path = dir.join("node.log");
    let child = serving(with_env(busbar(&dir)), &log_path, data);
    assert_upgraded_keeping(&dir, HOOK_URL, "siem.example");
    drop(child);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The password of the Console-style collector credential the file-held url carries: every
/// character a url forces an operator to percent-encode (`/`, `@`, `:`, `%`) is in it.
const PASSWORD: &str = "Zx9!q/7@pw:K%y";
/// [`PASSWORD`] as the url file spells it (RFC 3986 userinfo).
const PASSWORD_ENCODED: &str = "Zx9!q%2F7%40pw%3AK%25y";

/// The `Authorization` value a collector must be given for `console:PASSWORD` (RFC 7617).
fn basic_token() -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(format!("console:{PASSWORD}"))
}

/// Every spelling of the password `text` must never hold: raw, percent-encoded, the whole Basic
/// token, and the base64 of the password alone.
fn assert_password_absent(text: &str, what: &str) {
    use base64::Engine as _;
    let alone = base64::engine::general_purpose::STANDARD.encode(PASSWORD);
    for (spelling, name) in [
        (PASSWORD.to_owned(), "raw"),
        (PASSWORD_ENCODED.to_owned(), "percent-encoded"),
        (basic_token(), "base64 (user:password)"),
        (alone, "base64 (password alone)"),
    ] {
        assert!(
            !text.contains(&spelling),
            "{what} shows the collector password {name}:\n{text}"
        );
    }
}

/// A url file under `dir`, owner-only, holding `url` with no trailing newline.
fn url_file(dir: &Path, url: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join("otlp-url");
    std::fs::write(&path, url).expect("write the url file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("restrict the url file");
    path
}

/// An HTTP collector that keeps each request head as sent (case intact: the Basic token is
/// case-sensitive, which `common::otlp::collector` lowercases away).
fn raw_head_collector() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the collector");
    let port = listener.local_addr().expect("an address").port();
    let heads: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let keep = heads.clone();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let keep = keep.clone();
            std::thread::spawn(move || {
                let _ = conn.set_read_timeout(Some(Duration::from_secs(20)));
                let mut raw = Vec::new();
                let mut buf = [0u8; 8192];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                    }
                }
                let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(0);
                keep.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&raw[..end]).into_owned());
                let _ = conn.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                );
            });
        }
    });
    (port, heads)
}

/// An OTLP sink whose url is a `{ file: … }` reference, plus the 1.6.0 additions an operator makes.
fn file_url_config(dir: &Path, data: u16, file: &Path, insecure: bool) {
    let accept = if insecure {
        "    insecure_transport: { accept: plaintext, reason: \"loopback test collector\" }\n"
    } else {
        ""
    };
    write_1_5_5(
        dir,
        data,
        include_str!("fixtures/mock_provider.yaml"),
        &format!(
            "export:\n  trace:\n    module: otlp\n    settings:\n      url: {{ file: \"{}\" }}\n{accept}",
            file.display()
        ),
    );
}

fn drive(data: u16) {
    let body =
        br#"{"model":"test-model","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}"#;
    let _ = send(
        data,
        "POST",
        "/v1/messages",
        &[("Content-Type", "application/json")],
        body,
    );
}

/// GetBusbar/busbar-export-otlp#14. The OTLP `url` held in a file (the form Console operators
/// use) as `http://console:<percent-encoded password>@host/v1/traces`: the collector is given
/// `Authorization: Basic base64(console:<decoded password>)`, and neither `--validate` nor the
/// node's log shows the password in any spelling. (The collector is plaintext loopback so a
/// request can be read; the credential handling is the same on https.)
#[test]
fn an_otlp_url_held_in_a_file_sends_its_decoded_userinfo_as_basic_auth_and_never_logs_it() {
    let dir = scratch("file-url");
    stage(&dir, "export", OTLP_IMAGE);
    let data = common::boot::free_port();
    let (collector, heads) = raw_head_collector();
    let file = url_file(
        &dir,
        &format!("http://console:{PASSWORD_ENCODED}@127.0.0.1:{collector}/v1/traces"),
    );
    file_url_config(&dir, data, &file, true);

    let out = busbar(&dir)
        .arg("--validate")
        .output()
        .expect("run busbar --validate");
    let text = said(&out);
    if !out.status.success() {
        // Name why: the same file without userinfo (is it the file form or the content?), and the
        // node's own boot refusal, which names the secret source's reason where --validate does not.
        let boot_log = dir.join("boot.log");
        let boot = busbar(&dir)
            .stdout(std::fs::File::create(&boot_log).expect("boot log"))
            .stderr(
                std::fs::File::options()
                    .append(true)
                    .open(&boot_log)
                    .expect("boot log"),
            )
            .spawn();
        std::thread::sleep(Duration::from_secs(5));
        if let Ok(mut boot) = boot {
            let _ = boot.kill();
            let _ = boot.wait();
        }
        url_file(&dir, &format!("http://127.0.0.1:{collector}/v1/traces"));
        let control = busbar(&dir)
            .arg("--validate")
            .output()
            .expect("run busbar --validate");
        panic!(
            "--validate refuses a file-held url ({}):\n{text}\n--- control (same file, no userinfo): {}\n{}\n--- boot:\n{}",
            out.status,
            control.status,
            said(&control),
            std::fs::read_to_string(&boot_log).unwrap_or_default()
        );
    }
    assert_password_absent(&text, "--validate's output");

    let log_path = dir.join("node.log");
    let child = serving(busbar(&dir), &log_path, data);
    let deadline = Instant::now() + HEARD;
    let authorization = loop {
        drive(data);
        let found = heads.lock().unwrap().iter().find_map(|head| {
            head.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("authorization")
                    .then(|| value.trim().to_owned())
            })
        });
        if let Some(value) = found {
            break value;
        }
        assert!(
            Instant::now() < deadline,
            "the collector the url file named received no authorized request in {HEARD:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(
        authorization,
        format!("Basic {}", basic_token()),
        "the collector is given the decoded userinfo as Basic credentials"
    );
    for head in heads.lock().unwrap().iter() {
        let first = head.lines().next().unwrap_or_default();
        assert_password_absent(first, "the request line");
        assert!(
            !first.contains("console"),
            "the userinfo stays out of the request target: {first}"
        );
    }
    let log = std::fs::read_to_string(&log_path).unwrap_or_default();
    assert_password_absent(&log, "the node's log");
    drop(child);
    let _ = std::fs::remove_dir_all(&dir);
}

/// MIG-155-SHAPES, the hook shape (no settlement path, L1795): UNEDITED 1.5.5 text whose gate hook
/// has `settings:` reading the environment, attached to a pool, validates and boots migrated.
#[test]
fn an_unedited_1_5_5_hook_with_settings_validates_and_boots_migrated() {
    use e2e_support::WEBREQUEST_HOOK_IMAGE;
    let dir = scratch("unedited-hook");
    stage(&dir, "hook", WEBREQUEST_HOOK_IMAGE);
    let data = common::boot::free_port();
    write_1_5_5_unedited(
        &dir,
        data,
        &format!(
            "pools:\n  hooks: [gate]\n  e2e:\n    members:\n      - {{ model: test-model }}\n\
             hooks:\n  gate:\n    module: webrequest\n    kind: gate\n    prompt: ro\n    \
             timeout_ms: 2000\n    on_error: reject\n    settings:\n      url: {{ env: {GATE_URL} }}\n"
        ),
    );
    let out = busbar(&dir)
        .env(GATE_URL, "https://gate.example/decide")
        .arg("--validate")
        .output()
        .expect("run busbar --validate");
    assert!(
        out.status.success(),
        "--validate refuses the unedited 1.5.5 hook config ({}):\n{}",
        out.status,
        said(&out)
    );
    let log_path = dir.join("node.log");
    let mut command = busbar(&dir);
    command.env(GATE_URL, "https://gate.example/decide");
    let child = serving(command, &log_path, data);
    assert_upgraded_keeping(&dir, GATE_URL, "gate.example");
    drop(child);
    let _ = std::fs::remove_dir_all(&dir);
}

/// GetBusbar/busbar-export-otlp#14. A file-held `https://` url to a collector whose certificate
/// no root vouches for: the collector is dialled, but its handshake never completes (TLS
/// verification stays on), and the password is in neither the node's log nor `--validate`.
#[test]
fn an_otlp_url_held_in_a_file_to_an_untrusted_certificate_is_dialled_and_never_handshakes() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let certificate = busbar_contract::crypto::testing::cert::generate_simple_self_signed(vec![
        "127.0.0.1".into(),
    ])
    .expect("the untrusted certificate");
    let private = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()),
    );
    let tls = busbar_contract::crypto::tls::server_config(|b| {
        b.with_no_client_auth()
            .with_single_cert(vec![certificate.cert.der().clone()], private)
    })
    .expect("the collector's TLS configuration");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the collector");
    let port = listener.local_addr().expect("an address").port();
    let dialled = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    {
        let (dialled, completed) = (dialled.clone(), completed.clone());
        std::thread::spawn(move || {
            for mut conn in listener.incoming().flatten() {
                let (tls, dialled, completed) = (tls.clone(), dialled.clone(), completed.clone());
                std::thread::spawn(move || {
                    dialled.fetch_add(1, Ordering::SeqCst);
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(10)));
                    let Ok(mut session) = rustls::ServerConnection::new(tls) else {
                        return;
                    };
                    while session.is_handshaking() {
                        if session.complete_io(&mut conn).is_err() {
                            return;
                        }
                    }
                    completed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
    }

    let dir = scratch("file-url-tls");
    stage(&dir, "export", OTLP_IMAGE);
    let data = common::boot::free_port();
    let file = url_file(
        &dir,
        &format!("https://console:{PASSWORD_ENCODED}@127.0.0.1:{port}/v1/traces"),
    );
    file_url_config(&dir, data, &file, false);

    let out = busbar(&dir)
        .arg("--validate")
        .output()
        .expect("run busbar --validate");
    let text = said(&out);
    assert_password_absent(&text, "--validate's output");

    let log_path = dir.join("node.log");
    let child = serving(busbar(&dir), &log_path, data);
    let deadline = Instant::now() + HEARD;
    while dialled.load(Ordering::SeqCst) == 0 {
        drive(data);
        assert!(
            Instant::now() < deadline,
            "the https collector the url file named was never dialled in {HEARD:?} (--validate said:\n{text})"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        completed.load(Ordering::SeqCst),
        0,
        "a handshake completed with a certificate no root vouches for: TLS verification is off"
    );
    let log = std::fs::read_to_string(&log_path).unwrap_or_default();
    assert_password_absent(&log, "the node's log");
    drop(child);
    let _ = std::fs::remove_dir_all(&dir);
}
