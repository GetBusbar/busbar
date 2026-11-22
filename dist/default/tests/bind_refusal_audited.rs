// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![cfg(unix)]
#![cfg(linked_section_pools)]

mod common;

use busbar_contract::json::{self, JsonContainerTrait, JsonValueTrait};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

const ADMIN_TOKEN: &str = "bind-refusal-audited-admin-token";

const REFUSED_URL: &str = "http://127.0.0.1:9/sidecar";

/// The variable `scripts/test-libs.sh` names the request-log-webhook export image by. 1.6.0 ships
/// the former built-in sinks as installed plugins, so the sink under test is staged, not linked.
const WEBHOOK_IMAGE: &str = "BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB";

/// Stage the webhook export image under `dir/plugins`, signed under the fixture publisher.
fn stage_webhook(dir: &Path) {
    let library = PathBuf::from(std::env::var_os(WEBHOOK_IMAGE).unwrap_or_else(|| {
        panic!("{WEBHOOK_IMAGE} is unset: it names the export image under test (. scripts/test-libs.sh && test_libs); this test never skips")
    }));
    assert!(
        library.is_absolute() && library.is_file(),
        "{WEBHOOK_IMAGE} names an existing absolute image: {}",
        library.display()
    );
    let manifest =
        common::plugins::native_manifest("export", &library, common::plugins::FIXTURE_PUBLISHER);
    let name = manifest.name.clone();
    let bytes = std::fs::read(&library).expect("the image reads");
    let archive = common::plugins::signed(
        &common::credentials::harness_release_key(),
        manifest,
        &bytes,
    );
    std::fs::create_dir_all(dir.join("plugins")).unwrap();
    std::fs::write(dir.join("plugins").join(format!("{name}.tar.gz")), archive)
        .expect("stage the signed archive");
}

fn fixture_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "busbar-bind-refusal-audited-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write_configs(dir: &Path, data_port: u16, admin_port: u16) {
    stage_webhook(dir);
    std::fs::write(
        dir.join("providers.yaml"),
        "mock:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:9\"\n",
    )
    .unwrap();
    let key_hex = Command::new(common::boot::exe())
        .arg("--generate-signing-key")
        .output()
        .expect("run --generate-signing-key");
    assert!(key_hex.status.success(), "generate-signing-key failed");
    std::fs::write(dir.join("signing.key"), &key_hex.stdout).unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"listen: "127.0.0.1:{data_port}"
admin_listen: "127.0.0.1:{admin_port}"
store: {{module: memory}}
plugins: {plugins}
admin_require_mtls: false
identity-providers:
  admin-tokens:
    module: admin-tokens
    token: {{ env: BUSBAR_ADMIN_TOKEN }}
auth:
  chain:
    - keys
  signing_key: {{ file: "{key}" }}
  admin_auth:
    - admin-tokens
export:
  hook: {{ module: request-log-webhook, settings: {{ url: "{REFUSED_URL}" }}, insecure_transport: {{ accept: plaintext, reason: "loopback test sink" }} }}
providers:
  mock:
    api_key: {{ env: MOCK_KEY }}
models:
  test-model:
    provider: mock
"#,
            key = dir.join("signing.key").display(),
            plugins = common::plugins::trusted_config_document(&dir.join("plugins")),
        ),
    )
    .unwrap();
}

struct Reap(Child);
impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn admin_get(port: u16, path: &str) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .ok()?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).ok()?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    let chunked = head.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.trim().eq_ignore_ascii_case("chunked")
        })
    });
    let body = if chunked {
        dechunk(body)
    } else {
        body.to_string()
    };
    Some((status, body))
}

/// A chunked body's payload (RFC 9112 §7.1): each `<hex size>[;ext]\r\n<data>\r\n` up to the zero-size chunk.
fn dechunk(mut rest: &str) -> String {
    let mut out = String::new();
    while let Some((size, after)) = rest.split_once("\r\n") {
        let size = size.split(';').next().unwrap_or("").trim();
        let Ok(n) = usize::from_str_radix(size, 16) else {
            break;
        };
        if n == 0 || after.len() < n {
            break;
        }
        out.push_str(&after[..n]);
        rest = after[n..].strip_prefix("\r\n").unwrap_or(&after[n..]);
    }
    out
}

#[test]
fn a_loopback_webhook_refusal_at_boot_is_one_audit_record() {
    let dir = fixture_dir();
    let (data_port, admin_port) = (common::boot::free_port(), common::boot::free_port());
    write_configs(&dir, data_port, admin_port);
    let log_path = dir.join("out.log");
    let _dump = common::boot::DumpOnPanic(&log_path);
    let log = std::fs::File::create(&log_path).unwrap();
    let mut child = Reap(
        Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .env_remove("BUSBAR_PROVIDERS")
            .env("MOCK_KEY", "x")
            .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
            .env("RUST_LOG", "warn")
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("spawn busbar"),
    );

    let deadline = Instant::now() + Duration::from_secs(60);
    let body = loop {
        if let Some(status) = child.0.try_wait().expect("try_wait") {
            panic!("busbar exited ({status:?}) with the refused sink configured");
        }
        if let Some((200, body)) = admin_get(admin_port, "/api/v1/admin/audit?limit=100") {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "the admin listener never answered"
        );
        std::thread::sleep(Duration::from_millis(50));
    };

    let page: json::Value = json::parse_value(body.as_bytes()).expect("the audit page is JSON");
    let items = page["items"].as_array().expect("the page lists items");
    let refusals: Vec<&json::Value> = items
        .iter()
        .filter(|i| i["action"] == "plugin.need")
        .collect();
    assert_eq!(
        refusals.len(),
        1,
        "one record for the one refused need: {items:#?}"
    );
    let record = refusals[0];
    assert_eq!(record["outcome"], "rejected");
    assert_eq!(record["principal"], "host");
    let resource = record["resource"].as_str().expect("a resource");
    assert!(
        resource.starts_with("plugin:export/") && resource.ends_with(".refused"),
        "the sink's kind and the host's word: {resource}"
    );
    assert!(
        !resource.contains("127.0.0.1") && !resource.contains("http"),
        "no plugin setting reaches the chain: {resource}"
    );
    drop(child);
    let _ = std::fs::remove_dir_all(&dir);
}
