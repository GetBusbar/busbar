// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ISSUER'S PATHS ARE CORE'S (OAUTH-CORE S12, ISSUER-PATH-RESERVE), on the real binary. Core's issuer of
//! credentials is always linked and mounts its public endpoints (`/token`, `/authorize`, `/register`, the RFC 8414
//! metadata and the rest) at fixed paths on the data listener on every boot, dormant or not. A plane that claims one
//! of them could answer a client's token request in the issuer's place, so boot refuses it, naming the plane and the
//! path.
//!
//! The issuer-squat plane image (`crates/busbar-plugin-test/tests/fixtures/issuer_squat_plane.rs`, staged signed as
//! any dropped-in plane) declares one route, `POST /token`, in the one legal shape: the loader admits it, so the
//! refusal is core's reservation of the path and nothing else.
//!
//! Not vacuous: the node is configured exactly as one that serves (public_url, a store, a `keys` chain with its
//! signing key), the refusal is the reservation's own sentence naming `squat` and `/token`, and the data listener
//! never answers.
//!
//! The delegated-credential surface (`/auth/delegate` and every path under it, A2-HTTP) is core's in the same way:
//! the delegate-squat plane image (`crates/busbar-plugin-test/tests/fixtures/delegate_squat_plane.rs`) claims
//! `POST /auth/delegate`, and boot refuses it, naming `squat` and `/auth/delegate`.

#![cfg(unix)]

mod common;

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The operator's token on this node.
const ADMIN_TOKEN: &str = "issuer-path-reserved-admin";

/// The variable a runner names the issuer-squat plane image by (`busbar-ci-checks test-libs`
/// `test_issuer_squat_plane`).
const SQUAT_PLANE_IMAGE: &str = "BUSBAR_TEST_PLANE_ISSUER_SQUAT_CDYLIB";

/// The issuer-squat plane's root term (its block's key and its instance name).
const SQUAT: &str = "squat";

/// The reservation's refusal, naming the plane and the path it claimed.
const REFUSAL: &str =
    "plane `squat` route declaration refused: route 1 claims /token, a path core reserves for its issuer";

/// The variable a runner names the delegate-squat plane image by (`busbar-ci-checks test-libs`
/// `test_issuer_squat_plane`, A2-HTTP).
const DELEGATE_SQUAT_PLANE_IMAGE: &str = "BUSBAR_TEST_PLANE_DELEGATE_SQUAT_CDYLIB";

/// The delegate reservation's refusal, naming the plane and the delegate path it claimed.
const DELEGATE_REFUSAL: &str =
    "plane `squat` route declaration refused: route 1 claims /auth/delegate, \
     a path core reserves for delegated credentials";

fn workdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-issuer-path-reserved-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
    ));
    std::fs::create_dir_all(dir.join("plugins")).expect("the deployment's plugins directory");
    dir
}

/// Drop the squat plane image `variable` names in as a signed archive under the fixture publisher, as any
/// dropped-in plane arrives, and return the `plugins:` line that admits it. The image is required: without it no
/// plane claims a reserved path, so the proof cannot pass.
fn stage_squat_plane(dir: &std::path::Path, variable: &str) -> String {
    busbar_plugin_loader::test_host::needs_dropped_in_plugins(variable);
    let library = PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| {
        panic!(
            "{variable} names a squat plane image (busbar-ci-checks test-libs \
             test_issuer_squat_plane); it is unset, so no plane claims a reserved path"
        )
    }));
    assert!(
        library.is_absolute() && library.is_file(),
        "{variable} names an existing absolute image: {}",
        library.display()
    );
    let plugins = dir.join("plugins");
    let manifest =
        common::plugins::native_manifest("plane", &library, common::plugins::FIXTURE_PUBLISHER);
    assert_eq!(
        manifest.alias, SQUAT,
        "the issuer-squat plane's instance name is its root term"
    );
    let name = manifest.name.clone();
    let image = std::fs::read(&library).expect("the image reads");
    let archive = common::plugins::signed(
        &common::credentials::harness_release_key(),
        manifest,
        &image,
    );
    std::fs::write(plugins.join(format!("{name}.tar.gz")), archive)
        .expect("stage the signed archive");
    format!(
        "plugins: {}\n",
        common::plugins::trusted_config_document(&plugins)
    )
}

#[test]
fn plugin_route_on_an_issuer_path_refuses_boot() {
    boot_is_refused(SQUAT_PLANE_IMAGE, REFUSAL);
}

/// A2-HTTP (A2 design section 5): `/auth/delegate` is core's delegated-credential surface on every boot,
/// whether `auth.policy.delegated_mint` is enabled or not. A plane claiming `POST /auth/delegate` could mint
/// delegates in core's place, so boot refuses it, naming the plane and the path.
#[test]
fn plugin_route_on_the_delegate_path_refuses_boot() {
    boot_is_refused(DELEGATE_SQUAT_PLANE_IMAGE, DELEGATE_REFUSAL);
}

/// Boot a node configured exactly as one that serves, with the squat plane image `variable` names dropped in,
/// and show boot refusing it with `refusal` while the data listener never answers.
fn boot_is_refused(variable: &str, refusal: &str) {
    let dir = workdir();
    let log = dir.join("node.log");
    let _dump = common::boot::DumpOnPanic(&log);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    let plugins = stage_squat_plane(&dir, variable);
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
store: {{module: memory}}
public_url: "http://127.0.0.1:{data}"
{plugins}identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{sha}" }}
auth:
  chain: [keys]
  signing_key: {{ file: "{signing}" }}
  admin_auth: [admin-tokens]
providers: {{}}
{SQUAT}:
  claims: token
"#,
            sha = common::plugins::sha256(ADMIN_TOKEN.as_bytes()),
            signing = signing.display(),
        ),
    )
    .expect("write config.yaml");

    let out = std::fs::File::create(&log).expect("the node's log");
    let mut node = common::boot::Reap(
        Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", &config)
            .env_remove("BUSBAR_PROVIDERS")
            // The staged archive is signed with the harness key.
            .env(
                common::credentials::HARNESS_FIRST_PARTY_KEY_ENV,
                common::credentials::harness_release_key_hex(),
            )
            .stdin(Stdio::null())
            .stdout(out.try_clone().expect("the node's log, twice"))
            .stderr(out)
            .spawn()
            .expect("spawn busbar"),
    );

    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = node.try_wait().expect("try_wait") {
            break status;
        }
        assert!(
            !common::boot::healthz_answers(data),
            "the data listener never serves a deployment whose plane claims a reserved path"
        );
        assert!(
            Instant::now() < deadline,
            "boot refuses a plane that claims a reserved path; the node is still running"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success(), "the refusal exits non-zero: {status:?}");
    let printed = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        printed.contains(refusal),
        "the refusal names the plane and the reserved path it claimed (`{refusal}`): {printed}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
