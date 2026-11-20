// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE EXPORT IMAGES, DRIVEN THROUGH THE SHIPPED BINARY (OWED-095 batch P095-43, G:186): the
//! request-log-webhook export image is dropped in, signed and staged from the variable a runner
//! names it by (`scripts/test-libs.sh`: `export-webhook`). An unset variable is a failure naming
//! it: never a skip.

#![cfg(unix)]
#![cfg(linked_section_pools)]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The variable a runner names the dropped-in webhook export image by.
const WEBHOOK_IMAGE: &str = "BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB";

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
