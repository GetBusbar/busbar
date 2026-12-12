// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN SIGNATURE AND PIN AT BOOT, end to end on the real binary (the download page's claim: "The
//! engine checks each plugin archive's signature before it loads it. Pin a dropped-in plugin by its
//! archive's SHA-256 in `plugins.fetch`").
//!
//! One deployment, one dropped-in `kind: auth` archive, its publisher configured in
//! `plugins.trust.publishers` for exactly this plugin and the archive pinned in `plugins.fetch`:
//!
//! - signed by a key the configured publisher does not hold (its pin is right), and named by an
//!   identity provider: the boot refuses, and the refusal names the archive and the signature
//!   class (`tampered`); `allow_untrusted` is off and would never admit it anyway;
//! - signed by the publisher's own key but pinned to other bytes: the boot refuses at
//!   `plugins.fetch`, naming the archive; the signature is not what refused it;
//! - the same wrong pin is checked first (docs/plugins.md: the pin is checked against the exact
//!   archive bytes before the archive is used): process start refuses the archive before its
//!   signature is checked, and no admission line or load of it precedes the refusal;
//! - a dropped-in `kind: store` archive the configured publisher did not sign, named by
//!   `store.module`: the refusal names the archive and the signature check;
//! - the publisher's own signature and the exact pin: the boot serves.
//!
//! Each archive carries a real, separately built native image (the OIDC `kind: auth` image, the
//! actual application Store), so its compatibility stamp is right and only the signature or the
//! pin under test can refuse it.
//!
//! No refused boot ever serves.

#![cfg(unix)]

use crate::common;

use common::plugins;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The longest one boot may take to refuse.
const DEADLINE: Duration = Duration::from_secs(60);

/// The operator token the admin listener takes.
const ADMIN_TOKEN: &str = "e2e-plugin-signature-admin";

/// The kind of the dropped-in archive, and so which setting names its module.
#[derive(Clone, Copy)]
enum Kind {
    /// `kind: auth`, named by `identity-providers.sigcheck.module`.
    Auth,
    /// `kind: store`, named by `store.module`.
    Store,
}

impl Kind {
    fn word(self) -> &'static str {
        match self {
            Kind::Auth => "auth",
            Kind::Store => "store",
        }
    }

    /// The dropped-in image: a real, separately built native MIN-3 image (its compatibility
    /// stamp is right), so only its signature or its pin can refuse it. `kind: auth` is the
    /// token-verifying OIDC image, `kind: store` the actual application Store.
    fn image(self) -> PathBuf {
        match self {
            Kind::Auth => plugins::token_verifier_cdylib_path().unwrap_or_else(|| {
                plugins::missing(
                    "token-verifying `kind: auth` plugin's",
                    plugins::BUILD_PINNED,
                )
            }),
            Kind::Store => plugins::application_store_library(),
        }
    }

    /// The archive's plugin name (and the module word that names it): the image's stamped
    /// identity, never a test word (the loader refuses a manifest that disagrees with the stamp).
    fn module(self) -> String {
        plugins::native_image(&self.image()).name
    }
}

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

/// Whether the deployment names the archive's module as an identity provider.
enum Use {
    /// `identity-providers.sigcheck.module` names it.
    Named,
    /// Nothing names it.
    Unnamed,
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

/// [`boot_kind`] with a `kind: auth` archive.
fn boot(tag: &str, signer: Signer, pin: Pin, used: Use) -> Option<(i32, String)> {
    boot_kind(tag, Kind::Auth, signer, pin, used)
}

/// Drop the `kind` archive in, write the deployment around it and boot the binary until it exits.
/// `None`: it served (both listeners up, or still running at [`DEADLINE`]).
/// `Some((exit code, its whole output))`.
fn boot_kind(tag: &str, kind: Kind, signer: Signer, pin: Pin, used: Use) -> Option<(i32, String)> {
    let dir = scratch(tag);
    let plugins_dir = dir.join("plugins");
    let library = kind.image();
    let module = kind.module();
    let key = match signer {
        Signer::Publisher => common::credentials::harness_release_key(),
        Signer::Stranger => plugins::key(0x11),
    };
    let image = std::fs::read(&library).expect("the dropped-in image reads");
    std::fs::write(
        plugins_dir.join(format!("{module}.tar.gz")),
        plugins::signed(
            &key,
            plugins::native_manifest(kind.word(), &library, plugins::FIXTURE_PUBLISHER),
            &image,
        ),
    )
    .expect("drop the archive in");

    // The fixture publisher (the harness release key) trusted for exactly this plugin, and the
    // archive pinned by its SHA-256, as an operator states both.
    use busbar_contract::json::JsonValueMutTrait as _;
    let mut document = plugins::trusted_config_document(&plugins_dir);
    if let Pin::Wrong = pin {
        let wrong = plugins::sha256(b"an archive the operator never dropped in");
        document
            .as_object_mut()
            .expect("plugins config is an object")
            .insert(
                &"fetch",
                busbar_contract::json::json!([{
                    "url": format!("https://distribution-fixtures.example/{module}.tar.gz"),
                    "sha256": wrong,
                }]),
            );
    }
    let (provider, store) = match (kind, used) {
        (Kind::Auth, Use::Named) => (
            format!("  sigcheck:\n    module: {module}\n"),
            "memory".to_owned(),
        ),
        (Kind::Store, Use::Named) => (String::new(), module.clone()),
        (_, Use::Unnamed) => (String::new(), "memory".to_owned()),
    };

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
store: {{module: {store}}}
public_url: "http://127.0.0.1:{data}"
plugins: {document}
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{admin_sha256}" }}
{provider}auth:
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
        if start.elapsed() > DEADLINE
            || common::boot::log_shows_data_and_admin_listening(
                &std::fs::read_to_string(&log).unwrap_or_default(),
            )
        {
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
fn e2e_plugin_signature_a_key_its_publisher_does_not_hold_is_refused_at_boot() {
    let output = refused(
        "bad signature",
        boot("bad-signature", Signer::Stranger, Pin::Exact, Use::Named),
    );
    let module = Kind::Auth.module();
    let want = format!("\"{module}.tar.gz\" (kind auth) was not admitted: tampered");
    assert!(
        output.contains(&want),
        "the refusal names `{want}`: {output}"
    );
    assert!(
        output.contains("signature"),
        "the refusal names the check that refused the archive: {output}"
    );
    assert!(
        !output.contains("plugins.fetch failed"),
        "the exact pin is not what refused it: {output}"
    );
}

#[test]
fn e2e_plugin_signature_a_sha256_pin_naming_other_bytes_is_refused_at_boot() {
    let output = refused(
        "wrong pin",
        boot("wrong-pin", Signer::Publisher, Pin::Wrong, Use::Unnamed),
    );
    for want in [
        "plugins.fetch failed".to_owned(),
        format!("{}.tar.gz", Kind::Auth.module()),
    ] {
        assert!(
            output.contains(&want),
            "the refusal names `{want}`: {output}"
        );
    }
    for want in ["does not match the pin", "refetch failed"] {
        assert!(
            output.contains(want),
            "the refusal tells the operator the pin rejected the installed bytes (`{want}`): {output}"
        );
    }
    assert!(
        !output.contains("was not admitted: tampered"),
        "the archive's signature is its publisher's own; only the pin refused it: {output}"
    );
}

/// The refusal the scan of plugins.dir answers, before it reads an archive whose bytes are not
/// the pinned ones.
const PIN_FIRST: &str = "plugins.fetch failed before plugins.dir was scanned";

#[test]
fn e2e_plugin_signature_a_wrong_pin_refuses_the_archive_before_it_is_admitted_or_loaded() {
    // Named by an identity provider: were the archive admitted, the boot would go on to load it.
    let module = Kind::Auth.module();
    let output = refused(
        "pin first",
        boot("pin-first", Signer::Publisher, Pin::Wrong, Use::Named),
    );
    for want in [
        PIN_FIRST.to_owned(),
        "refused before its signature is checked".to_owned(),
        format!("\"{module}.tar.gz\""),
    ] {
        assert!(
            output.contains(&want),
            "the refusal names `{want}`: {output}"
        );
    }
    let refusal = output
        .find(PIN_FIRST)
        .expect("the pin refusal is in the log");
    let first_mention = output.find(&module).expect("the refusal names the archive");
    assert!(
        first_mention > refusal,
        "nothing of the archive is admitted, described or loaded before the pin refuses it: {output}"
    );
    for never in [
        "plugin validated",
        "was not admitted",
        "configured auth image is not admitted",
    ] {
        assert!(
            !output.contains(never),
            "a pin mismatch refuses the archive before its signature or any use of it (`{never}`): {output}"
        );
    }
}

#[test]
fn e2e_plugin_signature_a_store_archive_its_publisher_did_not_sign_is_refused_naming_the_file_and_check(
) {
    let output = refused(
        "store bad signature",
        boot_kind(
            "store-bad-signature",
            Kind::Store,
            Signer::Stranger,
            Pin::Exact,
            Use::Named,
        ),
    );
    for want in [
        "store.module".to_owned(),
        format!("\"{}.tar.gz\"", Kind::Store.module()),
        "signature".to_owned(),
        "tampered".to_owned(),
    ] {
        assert!(
            output.contains(&want),
            "the refusal names `{want}`: {output}"
        );
    }
    assert!(
        !output.contains(PIN_FIRST),
        "the exact pin is not what refused it: {output}"
    );
}

#[test]
fn e2e_plugin_signature_the_publishers_signature_and_the_exact_pin_boot() {
    let outcome = boot("good", Signer::Publisher, Pin::Exact, Use::Unnamed);
    if let Some((code, output)) = outcome {
        panic!(
            "the publisher's own signature and the exact pin must serve, exited {code}: {output}"
        );
    }
}
