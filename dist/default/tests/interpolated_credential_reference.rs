// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A PROVIDER CREDENTIAL REACHES THE NODE ONLY AS ITS REFERENCE, NEVER ITS BYTES, on the real binary
//! (OWED-095 F:154, re-homed from the deleted root test
//! `an_interpolated_credential_reaches_a_door_plane_as_its_reference_never_its_bytes`).
//!
//! A provider's `api_key` is a secret reference. Written as `${VAR}`, the interpolated value is an
//! inline literal, which the node refuses without echoing it (CHANGELOG 1.6.0 "An inline literal
//! where a secret reference belongs is refused without echoing it"; 1.5.5 refused it too, but
//! printed the value). Both tests set the secret only in the node process's own environment.
//!
//! - At boot: a deployment whose provider credential is interpolated is refused (the documented
//!   inline-literal sentence) and the planted bytes appear nowhere in what the node printed.
//! - At reload: a node serving the same credential as its reference `{ env: VAR }` is asked to
//!   reload an interpolated rewrite. The reload is refused, the serving generation is kept, and a
//!   later reload of a referenced rewrite is accepted. Every admin configuration read at open,
//!   after the refused reload and after the accepted one, every reload answer and the node's debug
//!   log hold none of the planted bytes (as written, hex or base64).
//!
//! Not vacuous: the boot refusal is the inline-literal sentence (the variable was read and
//! interpolated; an unset one is a different refusal), and each configuration read names the
//! provider the credential belongs to. The read after the accepted reload names the model that
//! reload added, so the documents scanned are the ones holding the credential at open and after a
//! refresh.
//!
//! What a plane is handed at open and refresh (its settings and owned sections) needs a recording
//! plane image, which this distribution does not have yet. That half is a NEEDS row
//! (SEC-INTERP-REF).

#![cfg(unix)]
#![cfg(linked_section_pools)]

mod common;

use base64::Engine as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The operator's token on these nodes.
const ADMIN_TOKEN: &str = "interpolated-credential-reference-admin";

/// The variable holding the provider credential: set on the node's process only.
const KEY_VAR: &str = "BUSBAR_SEC_INTERP_REF_PROVIDER_KEY";

/// Long and unlike anything else in the run, so a match is the secret and not chance.
const SECRET: &str = "sk-interp-ref-PLAINTEXT-5c1e9a07b3d24f68e0a1";

/// The documented inline-literal refusal (CHANGELOG 1.6.0), the part that never varies.
const INLINE_LITERAL: &str = "a secret value must be a REFERENCE, never an inline literal";

/// The provider the credential belongs to, and the models naming it.
const PROVIDER: &str = "interpref";
const MODEL: &str = "interpref-model";
const REFUSED_MODEL: &str = "interpref-model-refused";
const RELOADED_MODEL: &str = "interpref-model-reloaded";

/// The admin configuration reads an operator (and the Console) makes.
const CONFIG_READS: [&str; 6] = [
    "/api/v1/admin/config",
    "/api/v1/admin/config/settings",
    "/api/v1/admin/config/tree",
    "/api/v1/admin/config/versions",
    "/api/v1/admin/kinds/plane/instances",
    "/api/v1/admin/kinds/core/instances/routing",
];

/// How the provider credential is written.
#[derive(Clone, Copy)]
enum Written {
    /// `api_key: "${KEY_VAR}"`: interpolated into the document before it is parsed.
    Interpolated,
    /// `api_key: { env: KEY_VAR }`: a secret reference.
    Reference,
}

/// Every form the planted value could leak in.
fn planted_forms() -> [String; 3] {
    [
        SECRET.to_owned(),
        hex::encode(SECRET.as_bytes()),
        base64::engine::general_purpose::STANDARD.encode(SECRET.as_bytes()),
    ]
}

fn assert_no_secret(surface: &str, text: &str) {
    for form in planted_forms() {
        assert!(
            !text.contains(&form),
            "the provider credential's bytes appear in {surface}"
        );
    }
}

fn fixture_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-interpolated-credential-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
    ));
    std::fs::create_dir_all(&dir).expect("the fixture directory");
    dir
}

/// One node's deployment directory: ports, signing key and a provider catalog that is never dialled
/// (nothing here sends a call, so no far end is needed and none can be keyed).
struct Fixture {
    dir: PathBuf,
    data: u16,
    admin: u16,
    signing: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Fixture {
        let dir = fixture_dir(tag);
        let signing = common::chat_spend::signing_key(&dir);
        std::fs::write(
            dir.join("providers.yaml"),
            format!(
                "{PROVIDER}:\n  protocol: openai\n  base_url: \"https://127.0.0.1:{}\"\n  \
                 error_map: {{}}\n",
                common::boot::free_port()
            ),
        )
        .expect("write providers.yaml");
        Fixture {
            dir,
            data: common::boot::free_port(),
            admin: common::boot::free_port(),
            signing,
        }
    }

    fn config(&self) -> PathBuf {
        self.dir.join("config.yaml")
    }

    fn log(&self) -> PathBuf {
        self.dir.join("node.log")
    }

    /// Write `config.yaml`: the provider credential as `written`, and the models naming it.
    fn write(&self, written: Written, models: &[&str]) {
        let api_key = match written {
            Written::Interpolated => format!("\"${{{KEY_VAR}}}\""),
            Written::Reference => format!("{{ env: {KEY_VAR} }}"),
        };
        let mut text = format!(
            r#"config_version: 1
listen: "127.0.0.1:{data}"
admin_listen: "127.0.0.1:{admin}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_require_mtls: false
store: {{module: memory}}
public_url: "http://127.0.0.1:{data}"
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{sha}" }}
auth:
  chain: [keys]
  signing_key: {{ file: "{signing}" }}
  admin_auth: [admin-tokens]
providers:
  {PROVIDER}:
    api_key: {api_key}
models:
"#,
            data = self.data,
            admin = self.admin,
            sha = common::plugins::sha256(ADMIN_TOKEN.as_bytes()),
            signing = self.signing.display(),
        );
        for model in models {
            text.push_str(&format!("  {model}:\n    provider: {PROVIDER}\n"));
        }
        assert!(
            !text.contains(SECRET),
            "the deployment never writes the credential's bytes"
        );
        std::fs::write(self.config(), text).expect("write config.yaml");
    }

    /// Start the real binary on this deployment, the secret in its own environment only.
    fn spawn(&self) -> common::boot::Reap {
        let log = std::fs::File::create(self.log()).expect("the node's log");
        common::boot::Reap(
            Command::new(common::boot::exe())
                .env("BUSBAR_CONFIG", self.config())
                .env_remove("BUSBAR_PROVIDERS")
                .env(KEY_VAR, SECRET)
                .env_remove("RUST_LOG")
                .arg("--log")
                .arg("debug")
                .stdin(Stdio::null())
                .stdout(log.try_clone().expect("the node's log, twice"))
                .stderr(log)
                .spawn()
                .expect("spawn busbar"),
        )
    }

    fn read_log(&self) -> String {
        std::fs::read_to_string(self.log()).unwrap_or_default()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

fn wait_for(budget: Duration, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    done()
}

/// Every admin configuration read, each scanned. The full configuration read must name every one
/// of `names` and none of `absent`.
fn read_config_surfaces(admin: u16, when: &str, names: &[&str], absent: &[&str]) {
    for path in CONFIG_READS {
        let (status, body) = common::chat_spend::http(admin, "GET", path, Some(ADMIN_TOKEN), None);
        assert!(status != 0, "{when}: the admin listener answered {path}");
        assert_no_secret(&format!("GET {path} {when} ({status})"), &body);
        if path == "/api/v1/admin/config" {
            assert_eq!(
                status, 200,
                "{when}: the configuration read is served: {body}"
            );
            for name in names {
                assert!(
                    body.contains(name),
                    "{when}: the configuration read names `{name}`, so the document holding the \
                     credential is the one scanned: {body}"
                );
            }
            for name in absent {
                assert!(
                    !body.contains(name),
                    "{when}: the configuration read does not name `{name}`: {body}"
                );
            }
        }
    }
}

fn reload(admin: u16, when: &str) -> u16 {
    let (status, body) = common::chat_spend::http(
        admin,
        "POST",
        "/api/v1/admin/config/reload",
        Some(ADMIN_TOKEN),
        None,
    );
    assert!(
        status != 0,
        "{when}: the admin listener answered the reload"
    );
    assert_no_secret(
        &format!("POST /api/v1/admin/config/reload {when} ({status})"),
        &body,
    );
    status
}

#[test]
fn an_interpolated_credential_is_refused_at_boot_and_its_bytes_are_never_echoed() {
    let fixture = Fixture::new("boot");
    fixture.write(Written::Interpolated, &[MODEL]);
    let mut node = fixture.spawn();
    let _dump = common::boot::DumpOnPanic(&fixture.log());
    let mut exit = None;
    let exited = wait_for(Duration::from_secs(60), || {
        exit = node.try_wait().expect("try_wait");
        exit.is_some()
    });
    assert!(
        exited,
        "the node refuses a provider credential written as an interpolation; it did not exit"
    );
    let status = exit.expect("an exit status");
    assert!(!status.success(), "the refusal exits non-zero: {status:?}");
    let printed = fixture.read_log();
    assert!(
        printed.contains(INLINE_LITERAL),
        "the refusal is the documented inline-literal sentence (so the variable was read and \
         interpolated): {printed}"
    );
    assert_no_secret("the refused boot's output", &printed);
}

#[test]
fn an_interpolated_credential_is_refused_at_reload_and_a_referenced_one_never_surfaces() {
    let fixture = Fixture::new("reload");
    fixture.write(Written::Reference, &[MODEL]);
    let mut node = fixture.spawn();
    let _dump = common::boot::DumpOnPanic(&fixture.log());
    let served = wait_for(Duration::from_secs(60), || {
        if let Some(status) = node.try_wait().expect("try_wait") {
            panic!("busbar exited before serving ({status:?})");
        }
        // At debug every data worker logs its own "busbar listening", so the log alone does not
        // show the admin listener: wait until it accepts as well.
        common::boot::log_shows_data_and_admin_listening(&fixture.read_log())
            && common::boot::healthz_answers(fixture.data)
            && std::net::TcpStream::connect(("127.0.0.1", fixture.admin)).is_ok()
    });
    assert!(
        served,
        "busbar serves a deployment whose provider credential is a reference"
    );
    let admin = fixture.admin;
    read_config_surfaces(admin, "at open", &[PROVIDER, MODEL], &[]);

    fixture.write(Written::Interpolated, &[MODEL, REFUSED_MODEL]);
    let status = reload(admin, "of an interpolated credential");
    assert!(
        status >= 400,
        "a reload whose provider credential is interpolated is refused: {status}"
    );
    assert!(
        node.try_wait().expect("try_wait").is_none(),
        "the refused reload leaves the node serving"
    );
    read_config_surfaces(
        admin,
        "after the refused reload",
        &[PROVIDER, MODEL],
        &[REFUSED_MODEL],
    );

    fixture.write(Written::Reference, &[MODEL, RELOADED_MODEL]);
    let status = reload(admin, "of a referenced credential");
    assert!(
        status < 300,
        "a reload whose provider credential is a reference is accepted: {status}"
    );
    read_config_surfaces(
        admin,
        "after the accepted reload",
        &[PROVIDER, MODEL, RELOADED_MODEL],
        &[REFUSED_MODEL],
    );

    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(node.id().to_string())
        .status();
    if !wait_for(Duration::from_secs(30), || {
        node.try_wait().expect("try_wait").is_some()
    }) {
        let _ = node.kill();
    }
    let _ = node.wait();
    let log_text = fixture.read_log();
    assert!(
        log_text.contains("DEBUG"),
        "the node logged at debug, so the log under test is the verbose one"
    );
    assert_no_secret("the node's log", &log_text);
}
