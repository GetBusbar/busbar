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
//! WHAT A PLANE IS HANDED (RECORDING-PLANE). The recording plane image
//! (`crates/busbar-plugin-test/tests/fixtures/recording_plane.rs`, staged signed as any dropped-in
//! plane) writes down the exact settings core hands each of its opens: at boot and at every reload
//! (a reload opens the plane again: the refresh). It declares two secret positions
//! (`/vault/token`, `/vault/api_key`: D_SECRET_PATH) and one reference-capable plain position
//! (`/declared_ref`: D_REF_PATH), nothing else.
//!
//! - A credential written as its reference at a declared secret position reaches the plane, at
//!   open and at refresh, as its opaque handle `{"$secret": n}`; so does one written as an
//!   interpolation `${VAR}` there (core binds the fill to its reference, never the value).
//! - A reference at the one declared plain position reaches the plane resolved (the contract's
//!   D_REF_PATH), and that resolved value appears nowhere else in what the plane is handed.
//! - A credential interpolated, or written as a reference, at a position the plane did not
//!   declare never reaches it: the plane is never opened with that document.
//! - None of the planted values appears in the admin configuration reads or the node's debug log.
//!
//! Not vacuous: the interpolated non-credential values (`endpoint`, `args`) reach the plane filled,
//! so the variables were read; the declared reference reaches it resolved, so the recorder sees a
//! resolution where one is declared; every recorded open names its own phase.

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;

use base64::Engine as _;
use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The operator's token on these nodes.
const ADMIN_TOKEN: &str = "interpolated-credential-reference-admin";

/// The variable holding the provider credential: set on the node's process only.
const KEY_VAR: &str = "BUSBAR_SEC_INTERP_REF_PROVIDER_KEY";

/// Long and unlike anything else in the run, so a match is the secret and not chance.
const SECRET: &str = "sk-interp-ref-PLAINTEXT-5c1e9a07b3d24f68e0a1";

/// The variable a reference at the plane's declared plain position names, and its value: set on
/// the node's process only. It may reach the plane at that one position and nowhere else.
const REF_VAR: &str = "BUSBAR_SEC_INTERP_REF_DECLARED_REF";
const RESOLVED: &str = "declared-ref-RESOLVED-7f3b0c91e2d84a56b0c3";

/// A variable holding no secret, interpolated into non-credential positions of the plane's block.
const HOST_VAR: &str = "BUSBAR_SEC_INTERP_REF_HOST";
const HOST: &str = "upstream.invalid";

/// The variable a runner names the recording plane image by (`busbar-ci-checks test-libs`
/// `test_recording_plane`).
const RECORDING_PLANE_IMAGE: &str = "BUSBAR_TEST_PLANE_RECORDING_CDYLIB";

/// The recording plane's root term (its block's key and its instance name).
const RECORDING: &str = "recording";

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

/// Every form the planted values could leak in: the credential, and the value of the reference at
/// the plane's declared plain position (which only the plane may be handed, there).
fn planted_forms() -> [String; 6] {
    let b64 = base64::engine::general_purpose::STANDARD;
    [
        SECRET.to_owned(),
        hex::encode(SECRET.as_bytes()),
        b64.encode(SECRET.as_bytes()),
        RESOLVED.to_owned(),
        hex::encode(RESOLVED.as_bytes()),
        b64.encode(RESOLVED.as_bytes()),
    ]
}

fn assert_no_secret(surface: &str, text: &str) {
    for form in planted_forms() {
        assert!(
            !text.contains(&form),
            "a planted secret's bytes appear in {surface}"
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
    allow_private: true
pools:
  models:
"#,
            data = self.data,
            admin = self.admin,
            sha = common::plugins::sha256(ADMIN_TOKEN.as_bytes()),
            signing = self.signing.display(),
        );
        for model in models {
            text.push_str(&format!("    {model}:\n      provider: {PROVIDER}\n"));
        }
        assert!(
            !text.contains(SECRET),
            "the deployment never writes the credential's bytes"
        );
        std::fs::write(self.config(), text).expect("write config.yaml");
    }

    /// Start the real binary on this deployment, the secrets in its own environment only.
    fn spawn(&self) -> common::boot::Reap {
        let log = std::fs::File::create(self.log()).expect("the node's log");
        let mut command = Command::new(common::boot::exe());
        command
            .env("BUSBAR_CONFIG", self.config())
            .env_remove("BUSBAR_PROVIDERS")
            .env(KEY_VAR, SECRET)
            .env(REF_VAR, RESOLVED)
            .env(HOST_VAR, HOST)
            .env_remove("RUST_LOG")
            .arg("--log")
            .arg("debug")
            .stdin(Stdio::null())
            .stdout(log.try_clone().expect("the node's log, twice"))
            .stderr(log);
        if self.dir.join("plugins").is_dir() {
            // The staged archive is signed with the harness key (`stage_recording_plane`).
            command.env(
                common::credentials::HARNESS_FIRST_PARTY_KEY_ENV,
                common::credentials::harness_release_key_hex(),
            );
        }
        common::boot::Reap(command.spawn().expect("spawn busbar"))
    }

    /// Where the recording plane writes each open down.
    fn captured(&self) -> PathBuf {
        self.dir.join("captured")
    }

    /// Drop the recording plane image in as a signed archive under the fixture publisher, as any
    /// dropped-in plane arrives, and return the `plugins:` line that admits it. The image is
    /// required: without it nothing a plane is handed can be read, so the proof cannot pass.
    fn stage_recording_plane(&self) -> String {
        crate::common::needs_dropped_in_plugins(RECORDING_PLANE_IMAGE);
        let library = PathBuf::from(std::env::var_os(RECORDING_PLANE_IMAGE).unwrap_or_else(|| {
            panic!(
                "{RECORDING_PLANE_IMAGE} names the recording plane image (busbar-ci-checks test-libs \
                 test_recording_plane); it is unset, so what core hands a plane cannot be read"
            )
        }));
        assert!(
            library.is_absolute() && library.is_file(),
            "{RECORDING_PLANE_IMAGE} names an existing absolute image: {}",
            library.display()
        );
        let plugins = self.dir.join("plugins");
        std::fs::create_dir_all(&plugins).expect("the plugins directory");
        std::fs::create_dir_all(self.captured()).expect("the capture directory");
        let manifest =
            common::plugins::native_manifest("plane", &library, common::plugins::FIXTURE_PUBLISHER);
        assert_eq!(
            manifest.alias, RECORDING,
            "the recording plane's instance name is its root term"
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

    /// Write `config.yaml` for a recording node: the staged plane admitted by `plugins`, no
    /// provider, and the plane's block for `phase` with `extra` added.
    fn write_recording(&self, plugins: &str, phase: &str, extra: Extra) {
        let declared_interpolated = match extra {
            Extra::DeclaredInterpolated => format!("    api_key: \"${{{KEY_VAR}}}\"\n"),
            _ => String::new(),
        };
        let undeclared = match extra {
            Extra::UndeclaredInterpolated => format!(
                "  reg1:\n    token: \"${{{KEY_VAR}}}\"\n    env:\n      WHOLE: \"${{{KEY_VAR}}}\"\n      \
                 PART: \"Bearer ${{{KEY_VAR}}}\"\n"
            ),
            Extra::UndeclaredReference => format!("  stray:\n    api_key: {{ env: {KEY_VAR} }}\n"),
            _ => String::new(),
        };
        let text = format!(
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
{RECORDING}:
  capture_to: "{captured}"
  phase: {phase}
  vault:
    token: {{ env: {KEY_VAR} }}
{declared_interpolated}  declared_ref: {{ env: {REF_VAR} }}
  endpoint: "http://${{{HOST_VAR}}}/v1"
  args: ["--flag", "${{{HOST_VAR}}}"]
{undeclared}"#,
            data = self.data,
            admin = self.admin,
            sha = common::plugins::sha256(ADMIN_TOKEN.as_bytes()),
            signing = self.signing.display(),
            captured = self.captured().display(),
        );
        assert!(
            !text.contains(SECRET) && !text.contains(RESOLVED) && !text.contains(HOST),
            "the deployment never writes a planted value"
        );
        std::fs::write(self.config(), text).expect("write config.yaml");
    }

    /// Every settings document the plane recorded for `phase`, one per open, as handed.
    fn handed(&self, phase: &str) -> Vec<String> {
        std::fs::read_to_string(self.captured().join(format!("{phase}.open")))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Every record the plane wrote, of every phase: (file name, contents).
    fn every_record(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = std::fs::read_dir(self.captured())
            .map(|dir| {
                dir.flatten()
                    .map(|entry| {
                        (
                            entry.file_name().to_string_lossy().into_owned(),
                            std::fs::read_to_string(entry.path()).unwrap_or_default(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.sort();
        out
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

/// What a recording node's plane block adds to the references it always carries.
#[derive(Clone, Copy)]
enum Extra {
    Nothing,
    /// `vault.api_key: "${KEY_VAR}"`: an interpolated credential at a declared secret position.
    DeclaredInterpolated,
    /// `reg1.token`, `reg1.env.WHOLE`, `reg1.env.PART`: the credential interpolated (whole and in
    /// part) at credential positions the plane did not declare.
    UndeclaredInterpolated,
    /// `stray.api_key: { env: KEY_VAR }`: the credential's reference at a position the plane did
    /// not declare.
    UndeclaredReference,
}

/// Start `fixture`'s node and wait until both listeners serve.
fn serve(fixture: &Fixture) -> common::boot::Reap {
    let mut node = fixture.spawn();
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
    assert!(served, "busbar serves the deployment");
    node
}

/// Stop the node and return its log, which must hold no planted value.
fn stop(fixture: &Fixture, mut node: common::boot::Reap) {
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

/// `node` at `pointer` is the opaque secret handle core binds a declared secret position to.
fn assert_handle(at: &str, doc: &json::Value, pointer: &str, raw: &str) {
    let node = json::pointer(doc, pointer)
        .unwrap_or_else(|| panic!("{at}: the plane was handed its {pointer}: {raw}"));
    let handle = node
        .as_object()
        .filter(|map| map.len() == 1)
        .and_then(|map| map.get(&"$secret"))
        .and_then(json::Value::as_u64);
    assert!(
        handle.is_some_and(|n| (1..=65_535).contains(&n)),
        "{at}: the credential at {pointer} reaches the plane as its opaque handle \
         {{\"$secret\": n}}, never its bytes or its reference: {node}"
    );
}

/// Every open the plane recorded for `phase` was handed the credential only as handles, the
/// declared reference resolved at its one position, and the non-credential fills filled.
fn assert_handed_references(fixture: &Fixture, phase: &str, declared_interpolated: bool) {
    let handed = fixture.handed(phase);
    assert!(
        !handed.is_empty(),
        "the recording plane was opened for `{phase}` and wrote down what it was handed"
    );
    for (n, raw) in handed.iter().enumerate() {
        let at = format!("the settings core handed the plane at its `{phase}` open #{n}");
        let mut doc = json::parse_value(raw.as_bytes())
            .unwrap_or_else(|_| panic!("{at} are one JSON document"));
        assert_eq!(
            json::pointer(&doc, "/phase"),
            Some(&json::json!(phase)),
            "{at} are this phase's block: {raw}"
        );
        assert_eq!(
            json::pointer(&doc, "/declared_ref"),
            Some(&json::json!(RESOLVED)),
            "{at}: a reference at the plane's declared plain position (D_REF_PATH) reaches it \
             resolved, so the recorder sees a resolution where one is declared"
        );
        // The resolved value is at that one declared position: everything else is scanned for
        // every planted value.
        doc["declared_ref"] = json::Value::default();
        assert_no_secret(&at, &doc.to_string());
        assert_handle(&at, &doc, "/vault/token", raw);
        if declared_interpolated {
            assert_handle(&at, &doc, "/vault/api_key", raw);
        }
        assert_eq!(
            json::pointer(&doc, "/endpoint"),
            Some(&json::json!(format!("http://{HOST}/v1"))),
            "{at}: a non-credential interpolation reaches the plane filled (the variables were \
             read)"
        );
        assert_eq!(
            json::pointer(&doc, "/args"),
            Some(&json::json!(["--flag", HOST])),
            "{at}: an interpolation inside a list reaches the plane filled"
        );
    }
}

/// No record the plane wrote, of any phase, holds a planted value outside the declared position.
fn assert_no_record_holds_a_secret(fixture: &Fixture, when: &str) {
    for (file, text) in fixture.every_record() {
        for line in text.lines() {
            let mut doc = json::parse_value(line.as_bytes())
                .unwrap_or_else(|_| panic!("{when}: {file} holds one JSON document per line"));
            if json::pointer(&doc, "/declared_ref") == Some(&json::json!(RESOLVED)) {
                doc["declared_ref"] = json::Value::default();
            }
            assert_no_secret(
                &format!("{when}: the settings the plane recorded in {file}"),
                &doc.to_string(),
            );
        }
    }
}

/// A reload whose plane block carries the credential at a position the plane did not declare: the
/// plane is never opened with that document, no record holds the credential, the node serves on.
fn assert_never_handed(
    fixture: &Fixture,
    node: &mut common::boot::Reap,
    phase: &str,
    extra: Extra,
) {
    let plugins = format!(
        "plugins: {}\n",
        common::plugins::trusted_config_document(&fixture.dir.join("plugins"))
    );
    fixture.write_recording(&plugins, phase, extra);
    let _status = reload(fixture.admin, &format!("of `{phase}`"));
    assert_no_record_holds_a_secret(fixture, &format!("after the `{phase}` reload"));
    assert!(
        fixture.handed(phase).is_empty(),
        "the plane is never opened with a document that carries the credential at a position it \
         did not declare (`{phase}`): {:?}",
        fixture.handed(phase)
    );
    assert!(
        node.try_wait().expect("try_wait").is_none(),
        "the `{phase}` reload leaves the node serving"
    );
}

#[test]
fn an_interpolated_credential_reference_reaches_the_plane_as_a_handle_at_open_and_at_refresh() {
    let fixture = Fixture::new("record");
    let plugins = fixture.stage_recording_plane();
    fixture.write_recording(&plugins, "boot", Extra::Nothing);
    let _dump = common::boot::DumpOnPanic(&fixture.log());
    let mut node = serve(&fixture);
    assert_handed_references(&fixture, "boot", false);
    read_config_surfaces(fixture.admin, "at open", &[], &[]);

    fixture.write_recording(&plugins, "refresh", Extra::Nothing);
    let status = reload(fixture.admin, "of the referenced block");
    assert!(status < 300, "the reload is accepted: {status}");
    assert_handed_references(&fixture, "refresh", false);
    read_config_surfaces(fixture.admin, "after the refresh", &[], &[]);

    assert_never_handed(&fixture, &mut node, "stray", Extra::UndeclaredReference);
    assert_no_record_holds_a_secret(&fixture, "at the end");
    stop(&fixture, node);
}

#[test]
fn an_interpolated_credential_at_a_declared_secret_position_reaches_the_plane_as_a_handle() {
    let fixture = Fixture::new("declared");
    let plugins = fixture.stage_recording_plane();
    fixture.write_recording(&plugins, "boot", Extra::DeclaredInterpolated);
    let _dump = common::boot::DumpOnPanic(&fixture.log());
    let node = serve(&fixture);
    assert_handed_references(&fixture, "boot", true);
    read_config_surfaces(fixture.admin, "at open", &[], &[]);

    fixture.write_recording(&plugins, "refresh", Extra::DeclaredInterpolated);
    let status = reload(fixture.admin, "of the interpolated block");
    assert!(status < 300, "the reload is accepted: {status}");
    assert_handed_references(&fixture, "refresh", true);
    read_config_surfaces(fixture.admin, "after the refresh", &[], &[]);
    assert_no_record_holds_a_secret(&fixture, "at the end");
    stop(&fixture, node);
}

#[test]
fn an_interpolated_credential_at_an_undeclared_position_never_reaches_the_plane() {
    let fixture = Fixture::new("undeclared");
    let plugins = fixture.stage_recording_plane();
    fixture.write_recording(&plugins, "boot", Extra::Nothing);
    let _dump = common::boot::DumpOnPanic(&fixture.log());
    let mut node = serve(&fixture);
    assert_handed_references(&fixture, "boot", false);

    assert_never_handed(
        &fixture,
        &mut node,
        "undeclared",
        Extra::UndeclaredInterpolated,
    );
    read_config_surfaces(fixture.admin, "after the undeclared reload", &[], &[]);
    assert_no_record_holds_a_secret(&fixture, "at the end");
    stop(&fixture, node);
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
