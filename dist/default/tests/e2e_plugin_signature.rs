// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN SIGNATURE AND PIN AT BOOT, end to end on the real binary (the download page's claim: "The
//! engine checks each plugin archive's signature before it loads it. Pin a dropped-in plugin by its
//! archive's SHA-256 in `plugins.fetch`").
//!
//! One deployment, one dropped-in `kind: store` archive the store names, its publisher configured
//! in `plugins.trust.publishers` and the archive pinned in `plugins.fetch`. Each case changes one
//! thing, so each is the other's control:
//!
//! - the archive is signed by a key that is not the configured publisher's (its pin is right): the
//!   boot refuses, naming the archive and the signature refusal; `allow_untrusted` never admits it;
//! - the archive is signed by the publisher's own key but its pin names other bytes: the boot
//!   refuses at `plugins.fetch`, before the archive is scanned, naming the archive.
//!
//! Neither boot ever serves.

#![cfg(unix)]

mod common;

use common::plugins;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The longest one boot may take to refuse.
const DEADLINE: Duration = Duration::from_secs(60);

/// The dropped-in archive's plugin name (and alias), and the store module the deployment names.
const STORE: &str = "sigcheck-store";

/// The operator token the admin listener takes.
const ADMIN_TOKEN: &str = "e2e-plugin-signature-admin";

/// What the archive's manifest signature is made with.
enum Signer {
    /// The configured publisher's own key.
    Publisher,
    /// A key the configured publisher does not hold.
    Stranger,
}

/// What `plugins.fetch` pins the archive to.
enum Pin {
    /// The SHA-256 of the archive as dropped in.
    Exact,
    /// The SHA-256 of other bytes.
    Wrong,
}

fn scratch(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-e2e-plugin-signature-{tag}-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(dir.join("plugins")).expect("the deployment's plugins directory");
    dir
}

/// Drop the archive in, write the deployment around it and boot the binary until it exits.
/// `None`: it was still running at [`DEADLINE`] (it served). `Some((exit code, its whole output))`.
fn boot(tag: &str, signer: Signer, pin: Pin) -> Option<(i32, String)> {
    let dir = scratch(tag);
    let plugins_dir = dir.join("plugins");
    let key = match signer {
        Signer::Publisher => common::credentials::harness_release_key(),
        Signer::Stranger => plugins::key(0x11),
    };
    std::fs::write(
        plugins_dir.join(format!("{STORE}.tar.gz")),
        plugins::signed(
            &key,
            plugins::manifest("store", STORE, plugins::FIXTURE_PUBLISHER),
            b"sigcheck store image",
        ),
    )
    .expect("drop the archive in");

    // The fixture publisher (the harness release key) trusted for exactly this plugin, and the
    // archive pinned by its SHA-256, as an operator states both.
    let mut trust = plugins::trusted_config(&plugins_dir);
    if let Pin::Wrong = pin {
        let wrong = plugins::sha256(b"an archive the operator never dropped in");
        trust.fetch = serde_json::from_value(serde_json::json!([{
            "url": format!("https://distribution-fixtures.example/{STORE}.tar.gz"),
            "sha256": wrong,
        }]))
        .expect("the wrong pin");
    }
    let document = plugins::config_document(&trust);

    let data = common::boot::free_port();
    let admin = common::boot::free_port();
    let signing = common::chat_spend::signing_key(&dir);
    std::fs::write(dir.join("providers.yaml"), "{}\n").expect("write providers.yaml");
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            r#"config_version: 1
listen: "127.0.0.1:{data}"
admin_listen: "127.0.0.1:{admin}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_require_mtls: false
store: {{module: {STORE}}}
public_url: "http://127.0.0.1:{data}"
plugins: {document}
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{admin_sha256}" }}
auth:
  chain: [keys]
  signing_key: {{ file: "{signing}" }}
  admin_auth: [admin-tokens]
providers: {{}}
"#,
            admin_sha256 = plugins::sha256(ADMIN_TOKEN.as_bytes()),
            signing = signing.display(),
        ),
    )
    .expect("write config.yaml");

    let outcome = run(&dir, &config);
    let _ = std::fs::remove_dir_all(&dir);
    outcome
}

fn run(dir: &Path, config: &Path) -> Option<(i32, String)> {
    let log = dir.join("node.log");
    let out = std::fs::File::create(&log).expect("the node's log");
    let mut child = Command::new(common::boot::exe())
        .env("BUSBAR_CONFIG", config)
        .env_remove("BUSBAR_PROVIDERS")
        .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
        // `info`: a boot that served would log its `busbar listening` lines.
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(out.try_clone().expect("the node's log, twice"))
        .stderr(out)
        .spawn()
        .expect("spawn busbar");
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll busbar") {
            break Some(status);
        }
        if start.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let output = std::fs::read_to_string(&log).unwrap_or_default();
    status.map(|s| (s.code().unwrap_or(-1), output))
}

fn refused(case: &str, outcome: Option<(i32, String)>) -> String {
    let Some((code, output)) = outcome else {
        panic!("{case}: the boot served for {DEADLINE:?} instead of refusing");
    };
    assert_ne!(code, 0, "{case}: the boot must refuse: {output}");
    assert!(
        !common::boot::log_shows_data_and_admin_listening(&output),
        "{case}: a refused boot never serves: {output}"
    );
    output
}

#[test]
fn a_dropped_in_archive_signed_by_a_key_its_publisher_does_not_hold_is_refused_at_boot() {
    let output = refused(
        "bad signature",
        boot("bad-signature", Signer::Stranger, Pin::Exact),
    );
    for want in [
        format!("{STORE}.tar.gz"),
        format!(
            "signature from configured publisher '{}' is absent or invalid",
            plugins::FIXTURE_PUBLISHER
        ),
        "allow_untrusted never admits it".to_owned(),
    ] {
        assert!(
            output.contains(&want),
            "the refusal names `{want}`: {output}"
        );
    }
    assert!(
        !output.contains("plugins.fetch failed"),
        "the exact pin is not what refused it: {output}"
    );
}

#[test]
fn a_dropped_in_archive_whose_sha256_pin_names_other_bytes_is_refused_at_boot() {
    let output = refused(
        "wrong pin",
        boot("wrong-pin", Signer::Publisher, Pin::Wrong),
    );
    for want in ["plugins.fetch failed".to_owned(), format!("{STORE}.tar.gz")] {
        assert!(
            output.contains(&want),
            "the refusal names `{want}`: {output}"
        );
    }
    assert!(
        !output.contains("is absent or invalid"),
        "the archive's signature is its publisher's own; only the pin refused it: {output}"
    );
}
