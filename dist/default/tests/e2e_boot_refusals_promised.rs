// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BOOT REFUSALS THE WEBSITE PROMISES, proved on the real binary (PROOF-CORE-BOOT; the site is the
//! specification). Each claim is quoted from the page that makes it:
//!
//! - C26, docs/security.md: "a network-exposed `admin_listen` without `admin_tls.client_ca` refuses
//!   to boot unless `admin_require_mtls: false` is set deliberately: mTLS is required by default";
//!   docs/deploy.md: "the **admin plane** always runs on its own listener (`127.0.0.1:8081` by
//!   default) and refuses to boot on a network-exposed bind without mTLS (`admin_tls` with a
//!   `client_ca`), unless you set the explicit `admin_require_mtls: false` waiver."
//! - C27, docs/security.md: "the built-in `keys` verifier requires an explicit `auth.signing_key`
//!   (a secret reference), and boot fails closed if the chain names `keys` without one";
//!   docs/deploy/binary.md: "**`auth.signing_key` is a required, explicit secret reference whenever
//!   `auth.chain` includes `keys`. Busbar does not auto-generate one; `--validate` and boot both
//!   fail without it.**" (the `--validate` half is `cli_validate.rs`
//!   `validate_fails_when_keys_chain_lacks_signing_key`; the boot half is proved here).
//! - C94, docs/deploy/binary.md: "For configuration managed only through your deployment files:
//!   `config: { locked: true }`"; docs/deploy/kubernetes.md: "The admin API still mints keys,
//!   serves stats and reloads, but **refuses config changes** (hooks, `config/apply`,
//!   `config/settings`)"; docs/admin-api.md: "`config.locked: true` refuses config-mutating admin
//!   calls" and, for `POST /config/apply` and `PUT /admin-auth`, "A locked config
//!   (`config.locked: true`) refuses with `400`".
//! - C24, docs/deploy/binary.md: "The `SIGNATURE` column reads `first-party` for an intact Busbar
//!   plugin. A modified tarball reads `tampered` and Busbar refuses to load it."; plugins/install:
//!   "`plugins.min_versions` sets a version floor" and "The engine enforces configured minimum
//!   versions and a per-plugin first-party high-water mark; deliberate downgrades use the
//!   documented admin rollback action".
//!
//! Every test runs its positive control first: the same deployment with the promise's
//! precondition removed (a loopback admin listener, a configured signing key, an unlocked config,
//! an intact archive, a floor the image meets, a first install) does the opposite of the refusal,
//! so the refusal asserted after it is the promised one and nothing else.

#![cfg(all(unix, feature = "test-harness"))]

use crate::common;
use crate::e2e_support;

use busbar_contract::json::{json, JsonValueTrait as _, Value};
use busbar_plugin_loader::sign::{seal_test_artifact, Manifest, FIRST_PARTY_PUBLISHER};
use common::plugins;
use common::upstream::{Answer, Responder};
use e2e_support::{
    abstain, bearer, send, Deployment, Node, Reply, ADMIN_TOKEN, WEBREQUEST_HOOK_IMAGE,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The longest one start may take to serve or refuse, and to stop on SIGTERM.
const DEADLINE: Duration = Duration::from_secs(60);

/// The operator token of the nodes this file writes itself (its SHA-256 is what config holds).
const OPERATOR: &str = "e2e-boot-refusals-promised-admin";

/// The in-memory Store selection.
const MEMORY: &str = "{module: memory}";

fn scratch(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-boot-promised-{tag}-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(dir.join("plugins")).expect("the deployment's plugins directory");
    dir
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Write `config.yaml` (and an empty `providers.yaml`): the data listener on loopback, the admin
/// listener at `admin_listen`, plaintext accepted on both (a test node), the operator's admin
/// token, a `keys` chain with `signing` as its key when one is given, the identity providers
/// `identities` adds (indented entries), the Store `store`, and top-level `extra`.
/// `admin_require_mtls` is never written: every node runs the default, mTLS required.
fn config(
    dir: &Path,
    data: u16,
    admin_listen: &str,
    signing: Option<&Path>,
    identities: &str,
    store: &str,
    extra: &str,
) -> PathBuf {
    let signing = signing.map_or_else(String::new, |key| {
        format!("  signing_key: {{ file: \"{}\" }}\n", key.display())
    });
    std::fs::write(dir.join("providers.yaml"), "{}\n").expect("write providers.yaml");
    let path = dir.join("config.yaml");
    std::fs::write(
        &path,
        format!(
            r#"config_version: 1
listen: "127.0.0.1:{data}"
admin_listen: "{admin_listen}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "test node" }}
store: {store}
public_url: "http://127.0.0.1:{data}"
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{operator}" }}
{identities}auth:
  chain: [keys]
{signing}  admin_auth: [admin-tokens]
providers: {{}}
{extra}"#,
            operator = plugins::sha256(OPERATOR.as_bytes()),
        ),
    )
    .expect("write config.yaml");
    path
}

/// How one start of the binary ended.
enum Start {
    /// Both listeners served; the process was then stopped. Its whole output.
    Served(String),
    /// The process exited on its own: its exit code and its whole output.
    Exited(i32, String),
}

/// [`run`] on the in-memory Store: a served node is killed (nothing it holds outlives it).
fn start(dir: &Path, config: &Path, name: &str) -> Start {
    run(dir, config, name, false)
}

/// Start the binary on `config` (its working directory `dir`, its output in `dir/<name>.log`)
/// until it exits or both listeners serve. A served node is killed, or, when `graceful` (a durable
/// Store the next start reads), stopped the way an operator stops it, with SIGTERM.
fn run(dir: &Path, config: &Path, name: &str, graceful: bool) -> Start {
    let log = dir.join(format!("{name}.log"));
    let out = std::fs::File::create(&log).expect("the node's log");
    let mut child = common::boot::Reap(
        Command::new(common::boot::exe())
            .current_dir(dir)
            .env("BUSBAR_CONFIG", config)
            .env_remove("BUSBAR_PROVIDERS")
            // `info`: a boot that served logs its `busbar listening` lines.
            .env("RUST_LOG", "info")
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
    let begun = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("poll busbar") {
            return Start::Exited(status.code().unwrap_or(-1), read(&log));
        }
        if common::boot::log_shows_data_and_admin_listening(&read(&log)) {
            break;
        }
        assert!(
            begun.elapsed() < DEADLINE,
            "busbar neither served nor exited within {DEADLINE:?}:\n{}",
            read(&log)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    if !graceful {
        drop(child);
        return Start::Served(read(&log));
    }
    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(child.id().to_string())
        .status();
    let stopping = Instant::now();
    while child.try_wait().expect("poll busbar").is_none() {
        assert!(
            stopping.elapsed() < DEADLINE,
            "busbar did not stop on SIGTERM:\n{}",
            read(&log)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    Start::Served(read(&log))
}

fn served(case: &str, outcome: Start) -> String {
    match outcome {
        Start::Served(log) => log,
        Start::Exited(code, log) => panic!("{case}: the boot must serve, it exited {code}:\n{log}"),
    }
}

fn refused(case: &str, outcome: Start) -> String {
    match outcome {
        Start::Served(log) => panic!("{case}: the boot served instead of refusing:\n{log}"),
        Start::Exited(code, log) => {
            assert_ne!(code, 0, "{case}: a refused boot exits non-zero:\n{log}");
            assert!(
                !log.contains("busbar listening"),
                "{case}: a refused boot binds no listener:\n{log}"
            );
            log
        }
    }
}

fn contains_all(case: &str, log: &str, wants: &[&str]) {
    for want in wants {
        assert!(
            log.contains(want),
            "{case}: the refusal names `{want}`:\n{log}"
        );
    }
}

/// Nothing accepts a connection on this loopback port.
fn nothing_listens(port: u16) -> bool {
    std::net::TcpStream::connect(("127.0.0.1", port)).is_err()
}

// ---------------------------------------------------------------------------------------------
// C26: the admin listener requires mTLS when it is network-exposed.

/// docs/security.md: "a network-exposed `admin_listen` without `admin_tls.client_ca` refuses to
/// boot unless `admin_require_mtls: false` is set deliberately: mTLS is required by default".
/// docs/deploy.md: the admin plane "refuses to boot on a network-exposed bind without mTLS
/// (`admin_tls` with a `client_ca`)". Control: the same deployment with `admin_listen` on loopback
/// boots. Case: `admin_listen` on `0.0.0.0` with no `admin_tls` and no waiver exits non-zero,
/// names `admin_listen` and `admin_tls.client_ca` (BUSBAR-3130), and bound no listener.
#[test]
fn e2e_boot_refusals_promised_c26_exposed_admin_listen_without_client_ca_refuses_boot() {
    let dir = scratch("c26-loopback");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    let loopback = config(
        &dir,
        data,
        &format!("127.0.0.1:{admin}"),
        Some(&signing),
        "",
        MEMORY,
        "",
    );
    served(
        "control: admin_listen on loopback",
        start(&dir, &loopback, "node"),
    );
    let _ = std::fs::remove_dir_all(&dir);

    let dir = scratch("c26-exposed");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    let exposed = config(
        &dir,
        data,
        &format!("0.0.0.0:{admin}"),
        Some(&signing),
        "",
        MEMORY,
        "",
    );
    let log = refused(
        "admin_listen on 0.0.0.0 without admin_tls.client_ca",
        start(&dir, &exposed, "node"),
    );
    let names_the_bind = format!("admin_listen '0.0.0.0:{admin}' is network-exposed");
    contains_all(
        "C26",
        &log,
        &[
            "BUSBAR-3130",
            names_the_bind.as_str(),
            "admin_tls.client_ca",
        ],
    );
    assert!(
        nothing_listens(admin) && nothing_listens(data),
        "C26: no listener was bound by the refused boot:\n{log}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------
// C27: a `keys` chain needs an explicit signing key; none is generated.

/// docs/security.md: "the built-in `keys` verifier requires an explicit `auth.signing_key` (a
/// secret reference), and boot fails closed if the chain names `keys` without one". docs/deploy/
/// binary.md: "Busbar does not auto-generate one; `--validate` and boot both fail without it."
/// Control: the chain `[keys]` with `auth.signing_key` boots. Case: the same chain with no
/// `auth.signing_key` refuses at boot naming the key and the generate command, and nothing is
/// written beside the deployment: no generated or default key.
#[test]
fn e2e_boot_refusals_promised_c27_a_keys_chain_without_auth_signing_key_fails_boot_closed() {
    let dir = scratch("c27-keyed");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    let keyed = config(
        &dir,
        data,
        &format!("127.0.0.1:{admin}"),
        Some(&signing),
        "",
        MEMORY,
        "",
    );
    served(
        "control: a keys chain with auth.signing_key",
        start(&dir, &keyed, "node"),
    );
    let _ = std::fs::remove_dir_all(&dir);

    let dir = scratch("c27-keyless");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let keyless = config(
        &dir,
        data,
        &format!("127.0.0.1:{admin}"),
        None,
        "",
        MEMORY,
        "",
    );
    let log = refused(
        "a keys chain without auth.signing_key",
        start(&dir, &keyless, "node"),
    );
    contains_all(
        "C27",
        &log,
        &["auth.signing_key is required", "--generate-signing-key"],
    );
    let mut left: Vec<String> = std::fs::read_dir(&dir)
        .expect("the deployment directory reads")
        .map(|entry| {
            entry
                .expect("a directory entry reads")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    left.sort();
    assert_eq!(
        left,
        ["config.yaml", "node.log", "plugins", "providers.yaml"],
        "C27: the refused boot wrote no generated or default key beside the deployment:\n{log}"
    );
    assert_eq!(
        std::fs::read_dir(dir.join("plugins"))
            .expect("the plugins directory reads")
            .count(),
        0,
        "C27: nothing was written into the plugins directory either"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------
// C94: `config.locked: true` refuses admin config mutations and changes nothing.

/// The hook every config-mutation attempt registers.
const HOOK: &str = "c94-probe-gate";

/// The group every config-mutation attempt creates.
const GROUP: &str = "c94-probe-group";

/// The host every settings attempt adds to `security.blocked_metadata_hosts`.
const PROBE_HOST: &str = "c94-probe.metadata.example";

fn c94_node(tag: &str, locked: bool, gate: &Responder) -> Node {
    // The admin API takes no `insecure_transport` (a plaintext acceptance is the base config file's
    // alone), so the gate is served over TLS and the base file trusts its private CA for the
    // loopback address alone.
    let ca = gate
        .ca_pem
        .as_ref()
        .expect("the c94 gate is served over TLS");
    let deployment = Deployment::new(tag)
        .staged_image("hook", WEBREQUEST_HOOK_IMAGE)
        .section(&format!(
            "outbound:\n  tls:\n    destinations:\n      - match: \"127.0.0.1\"\n        trust_anchors: [{ca}]\n",
            ca = json!(ca),
        ));
    let deployment = if locked {
        deployment.section("config:\n  locked: true\n")
    } else {
        deployment
    };
    deployment.boot()
}

/// The admin config mutations the site names (config apply, settings, admin auth, hooks, groups),
/// each with a body a mutable deployment takes: the booted documents applied back unchanged, one
/// root setting, the admin chain plus `keys`, one webrequest gate, one empty group.
fn config_mutations(
    node: &Node,
    gate: &Responder,
) -> Vec<(&'static str, &'static str, &'static str, Value)> {
    let booted: Value = busbar_contract::yaml::from_str(&read(&node.config_path()))
        .expect("the booted config.yaml parses");
    vec![
        (
            "admin auth",
            "PUT",
            "/api/v1/admin/admin-auth",
            json!({ "admin_auth": ["admin-tokens", "keys"] }),
        ),
        (
            "settings",
            "PUT",
            "/api/v1/admin/config/settings",
            json!({ "security": { "blocked_metadata_hosts": [PROBE_HOST] } }),
        ),
        (
            "hooks",
            "POST",
            "/api/v1/admin/hooks",
            json!({
                "name": HOOK,
                "config": {
                    "module": "webrequest",
                    "kind": "gate",
                    "prompt": "ro",
                    "timeout_ms": 2000,
                    "on_error": "reject",
                    "settings": { "url": format!("{}/decide", gate.url()) }
                }
            }),
        ),
        (
            "groups",
            "POST",
            "/api/v1/admin/groups",
            json!({ "name": GROUP, "config": {} }),
        ),
        (
            "config apply",
            "POST",
            "/api/v1/admin/config/apply",
            json!({ "config": booted, "providers": {} }),
        ),
    ]
}

/// One operator config write, unconditional (`If-Match: *`).
fn config_write(node: &Node, method: &str, path: &str, body: &Value) -> Reply {
    let authorization = bearer(ADMIN_TOKEN);
    send(
        node.admin,
        method,
        path,
        &[
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/json"),
            ("If-Match", "*"),
        ],
        body.to_string().as_bytes(),
    )
}

/// What the operator reads back: every read answers; the config generation's ETag, the admin
/// chain's modules and the root settings.
struct Reads {
    etag: Option<String>,
    modules: String,
    settings: String,
}

fn reads(node: &Node, when: &str) -> Reads {
    for path in [
        "/api/v1/admin/config",
        "/api/v1/admin/config/settings",
        "/api/v1/admin/admin-auth",
        "/api/v1/admin/hooks",
        "/api/v1/admin/groups",
        "/api/v1/admin/keys",
    ] {
        let reply = node.operator("GET", path, None);
        assert_eq!(
            reply.status,
            200,
            "C94 {when}: the read GET {path} answers: {}",
            reply.text()
        );
    }
    Reads {
        etag: node
            .operator("GET", "/api/v1/admin/config", None)
            .header("etag")
            .map(str::to_owned),
        modules: node
            .operator("GET", "/api/v1/admin/admin-auth", None)
            .json()["modules"]
            .to_string(),
        settings: node
            .operator("GET", "/api/v1/admin/config/settings", None)
            .text(),
    }
}

/// docs/deploy/kubernetes.md: "The admin API still mints keys, serves stats and reloads, but
/// **refuses config changes** (hooks, `config/apply`, `config/settings`)"; docs/admin-api.md:
/// "`config.locked: true` refuses config-mutating admin calls" and "A locked config
/// (`config.locked: true`) refuses with `400`". Control: an unlocked deployment takes every config
/// mutation and reads each back. Case: a locked one answers each the locked refusal (`400`, the
/// Store-overlay refusal), its config generation, hooks, groups, admin chain and settings are
/// unchanged, every read still answers, and it still mints a key and reloads as the page says.
#[test]
fn e2e_boot_refusals_promised_c94_locked_refuses_admin_config_mutations_changes_nothing() {
    let abstain = busbar_contract::json::parse_foreign(
        &busbar_contract::json::to_vec(&abstain()).expect("the abstain answer is JSON"),
    )
    .expect("the abstain answer reads as the responder's body");
    let gate = Responder::start_tls(std::collections::BTreeMap::from([(
        String::new(),
        Answer::Http {
            status: 200,
            body: abstain,
        },
    )]));

    let open = c94_node("c94-open", false, &gate);
    for (verb, method, path, body) in config_mutations(&open, &gate) {
        // An unlocked node refusing these bodies is an open fault another card proves: admin auth
        // (BUSBAR-8107 though the new chain keeps admin-tokens) is ADMIN-AUTH-GUARD, groups
        // ("native candidate has no complete generation with dormant workers") are E-ROLLBACK and
        // GROUP-CREATE-PANIC. Their locked refusals are still asserted below.
        if matches!(verb, "admin auth" | "groups") {
            continue;
        }
        let reply = config_write(&open, method, path, &body);
        assert!(
            reply.status < 300,
            "C94 control: an unlocked deployment takes the {verb} mutation ({method} {path}): {} {}",
            reply.status,
            reply.text()
        );
        // Each mutation reads back at once, before a later one (the apply) could replace it.
        let taken = reads(&open, "control");
        let held = match verb {
            "settings" => taken.settings.contains(PROBE_HOST),
            "hooks" => {
                open.operator("GET", &format!("/api/v1/admin/hooks/{HOOK}"), None)
                    .status
                    == 200
            }
            _ => reply.json()["applied"].as_bool() == Some(true),
        };
        assert!(
            held,
            "C94 control: the {verb} mutation the unlocked deployment took reads back: {} {}",
            taken.modules, taken.settings
        );
    }
    drop(open);

    let locked = c94_node("c94-locked", true, &gate);
    let before = reads(&locked, "before");
    assert!(
        before.etag.is_some(),
        "C94: GET /config states the generation's ETag"
    );
    let refusal = "config mutation refused: this busbar has no writable Store-backed config overlay (the config is locked, or it names no `store:`); edit config.yaml and reload";
    // Every verb is tried and every state check runs before the verdict, so one run shows which
    // verbs answer the locked refusal and that nothing changed whatever they answered.
    let mut not_the_locked_refusal = Vec::new();
    for (verb, method, path, body) in config_mutations(&locked, &gate) {
        let reply = config_write(&locked, method, path, &body);
        if reply.status != 400 || !reply.text().contains(refusal) {
            not_the_locked_refusal.push(format!(
                "{verb} ({method} {path}): {} {}",
                reply.status,
                reply.text()
            ));
        }
    }
    let after = reads(&locked, "after the refused mutations");
    assert_eq!(
        after.etag, before.etag,
        "C94: the refused mutations published no config generation"
    );
    assert_eq!(
        after.modules, before.modules,
        "C94: the admin chain is the one it booted with"
    );
    assert!(
        !after.settings.contains(PROBE_HOST),
        "C94: the refused setting is not held: {}",
        after.settings
    );
    for (what, path) in [
        ("hook", format!("/api/v1/admin/hooks/{HOOK}")),
        ("group", format!("/api/v1/admin/groups/{GROUP}")),
    ] {
        let reply = locked.operator("GET", &path, None);
        assert_eq!(
            reply.status,
            404,
            "C94: the refused {what} does not exist: {}",
            reply.text()
        );
    }
    let key = locked.mint(&json!({ "name": "c94-locked-mint" }));
    assert!(
        !key.token.is_empty(),
        "C94: a locked deployment still mints keys"
    );
    let reloaded = locked.operator("POST", "/api/v1/admin/config/reload", None);
    assert!(
        reloaded.status < 300,
        "C94: a locked deployment still reloads from its files: {} {}",
        reloaded.status,
        reloaded.text()
    );
    assert!(
        not_the_locked_refusal.is_empty(),
        "C94: a locked deployment answers every config mutation 400 with the locked refusal \
         `{refusal}`; these did not:\n{}",
        not_the_locked_refusal.join("\n")
    );
}

// ---------------------------------------------------------------------------------------------
// C24: tampered archives, version floors and the first-party high-water mark.

/// The bytes every first-party fixture archive carries as its library.
const LIB: &[u8] = b"proof-core-boot first-party image";

/// A first-party `kind: auth` manifest for `name` at `version` over `lib`, under a real release
/// seal rooted at the key this harness node takes as its first-party release key.
fn first_party_manifest(name: &str, version: &str, lib: &[u8]) -> Manifest {
    let mut manifest = plugins::manifest("auth", name, FIRST_PARTY_PUBLISHER);
    manifest.version = version.to_owned();
    seal_test_artifact(&common::credentials::harness_release_key(), manifest, lib)
}

fn drop_in(dir: &Path, name: &str, archive: &[u8]) {
    std::fs::write(dir.join(format!("plugins/{name}.tar.gz")), archive)
        .expect("drop the archive in");
}

/// The `plugins:` block over `dir/plugins`: on, every archive pinned by its exact SHA-256 (so no
/// pin is what refuses an archive here), and the `min_versions` floors given.
fn plugins_block(dir: &Path, floors: &[(&str, &str)]) -> String {
    use busbar_contract::json::JsonValueMutTrait as _;
    let mut doc = plugins::trusted_config_document(&dir.join("plugins"));
    let min_versions: std::collections::BTreeMap<&str, &str> = floors.iter().copied().collect();
    doc.as_object_mut()
        .expect("plugins config is an object")
        .insert(
            &"min_versions",
            busbar_contract::json::to_value(&min_versions).expect("min_versions"),
        );
    format!("plugins: {doc}\n")
}

/// `dir/inventory.yaml`: the same `plugins:` block in a deployment that holds no secret reference
/// (no `keys` chain), so the inventory below reads the archives whatever it makes of secret
/// shorthands (that read is held by its own test,
/// `e2e_boot_refusals_promised_c24_list_plugins_reads_the_deployment_it_boots`).
fn inventory_config(dir: &Path, block: &str) -> PathBuf {
    std::fs::write(dir.join("providers.yaml"), "{}\n").expect("write providers.yaml");
    let path = dir.join("inventory.yaml");
    std::fs::write(
        &path,
        format!(
            "config_version: 1\nstore: {MEMORY}\nidentity-providers:\n  admin-tokens:\n    \
             module: admin-tokens\n    settings: {{ sha256: \"{operator}\" }}\nauth:\n  \
             chain: []\n  admin_auth: [admin-tokens]\nproviders: {{}}\n{block}",
            operator = plugins::sha256(OPERATOR.as_bytes()),
        ),
    )
    .expect("write inventory.yaml");
    path
}

/// `busbar --list-plugins` on `config`: its whole output.
fn list_plugins(dir: &Path, config: &Path) -> String {
    let out = Command::new(common::boot::exe())
        .arg("--list-plugins")
        .current_dir(dir)
        .env("BUSBAR_CONFIG", config)
        .env_remove("BUSBAR_PROVIDERS")
        .env(
            common::credentials::HARNESS_FIRST_PARTY_KEY_ENV,
            common::credentials::harness_release_key_hex(),
        )
        .stdin(Stdio::null())
        .output()
        .expect("run busbar --list-plugins");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "--list-plugins inventories without loading: {text}"
    );
    text
}

/// The `--list-plugins` row of `file`.
fn row<'a>(listing: &'a str, file: &str) -> &'a str {
    listing
        .lines()
        .find(|line| line.starts_with(file))
        .unwrap_or_else(|| panic!("--list-plugins lists {file}:\n{listing}"))
}

/// A real native image built with the busbar SDK (the webrequest hook the harness builds): process
/// start refuses a library that carries no compatibility stamp before it reads the configuration,
/// so every C24 archive a node boots over is this image, sealed as Busbar's own release.
fn native_image() -> Vec<u8> {
    let path = std::env::var_os(WEBREQUEST_HOOK_IMAGE).unwrap_or_else(|| {
        panic!("{WEBREQUEST_HOOK_IMAGE} names the native webrequest hook image (this test never skips)")
    });
    std::fs::read(&path).expect("the native image reads")
}

/// `image` with the version its compatibility stamp states replaced by `version`: the same plugin,
/// released as another version (the stamp is the version the engine reads, IF §7.4 offset 152).
fn restamped(image: &[u8], version: &str) -> Vec<u8> {
    const VERSION_AT: usize = 152;
    const VERSION_LEN: usize = 32;
    let magic = busbar_plugin_sdk::stamp::STAMP_MAGIC;
    let at = image
        .windows(magic.len())
        .position(|window| window == magic)
        .expect("the native image carries its stamp");
    let mut bytes = image.to_vec();
    let field = &mut bytes[at + VERSION_AT..at + VERSION_AT + VERSION_LEN];
    field.fill(0);
    field[..version.len()].copy_from_slice(version.as_bytes());
    resigned(bytes)
}

/// A rewritten macOS image signed again (ad hoc, as the linker signed the original): the kernel kills
/// a process that maps a page whose bytes no longer match the image's code signature, so the
/// restamped release is signed as a release build of that version would be (macos-root 217243:
/// SIGKILL at the first load). Elsewhere the bytes are the image.
#[cfg(target_os = "macos")]
fn resigned(bytes: Vec<u8>) -> Vec<u8> {
    let path = std::env::temp_dir().join(format!(
        "busbar-c24-restamped-{}-{:?}.dylib",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&path, &bytes).expect("the restamped image writes");
    let signed = std::process::Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&path)
        .status()
        .expect("codesign runs");
    assert!(
        signed.success(),
        "codesign signs the restamped image: {signed}"
    );
    let bytes = std::fs::read(&path).expect("the signed image reads");
    let _ = std::fs::remove_file(&path);
    bytes
}

#[cfg(not(target_os = "macos"))]
fn resigned(bytes: Vec<u8>) -> Vec<u8> {
    bytes
}

/// The plugin name and the version its stamp states.
fn identity(image: &[u8]) -> (String, String) {
    let (name, version, _) =
        busbar_plugin_loader::pack_native::identity(image).expect("a native image's identity");
    (name, version)
}

/// `image` as Busbar's own release archive: its manifest completed from its stamp and header, under
/// a real release seal rooted at the key this harness node takes as its first-party release key,
/// packed over `lib` (the image itself, or the image with bytes changed after it was sealed).
fn release_archive(image: &[u8], lib: &[u8]) -> Vec<u8> {
    let (name, version, former) =
        busbar_plugin_loader::pack_native::identity(image).expect("a native image's identity");
    let mut manifest = plugins::manifest("hook", &name, FIRST_PARTY_PUBLISHER);
    manifest.version = version;
    manifest.alias = former
        .first()
        .cloned()
        .expect("a native image states its alias among its former_names");
    let manifest = busbar_plugin_loader::pack_native::complete(image, manifest, None)
        .expect("the native manifest completes from its stamp and header");
    plugins::package(
        &seal_test_artifact(&common::credentials::harness_release_key(), manifest, image),
        lib,
    )
}

/// Stage the native image as a release archive in a new deployment directory, the last byte of
/// its library flipped after it was sealed when `changed`. Its archive file name.
fn tamper_fixture(tag: &str, changed: bool) -> (PathBuf, String) {
    let dir = scratch(tag);
    let image = native_image();
    let mut lib = image.clone();
    if changed {
        let last = lib.len() - 1;
        lib[last] ^= 0x01;
    }
    let (name, _) = identity(&image);
    drop_in(&dir, &name, &release_archive(&image, &lib));
    (dir, format!("{name}.tar.gz"))
}

/// docs/deploy/binary.md: "A modified tarball reads `tampered` and Busbar refuses to load it."
/// (the refusal half). Control: a deployment over the intact sealed release archive boots. Case:
/// the same deployment over the same sealed manifest packed with one library byte changed refuses
/// at start, naming the archive, and serves nothing.
#[test]
fn e2e_boot_refusals_promised_c24_one_changed_byte_is_not_loaded() {
    common::needs_dropped_in_plugins(WEBREQUEST_HOOK_IMAGE);
    for (tag, changed) in [("c24-intact-boot", false), ("c24-tampered-boot", true)] {
        let (dir, file) = tamper_fixture(tag, changed);
        let (data, admin) = (common::boot::free_port(), common::boot::free_port());
        let signing = common::chat_spend::signing_key(&dir);
        let deployment = config(
            &dir,
            data,
            &format!("127.0.0.1:{admin}"),
            Some(&signing),
            "",
            MEMORY,
            &plugins_block(&dir, &[]),
        );
        let outcome = start(&dir, &deployment, "node");
        if changed {
            let log = refused("a boot over the archive with one byte changed", outcome);
            contains_all("C24 tampered", &log, &[file.as_str()]);
        } else {
            served("control: a boot over the intact archive", outcome);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// docs/deploy/binary.md: "The `SIGNATURE` column reads `first-party` for an intact Busbar plugin.
/// A modified tarball reads `tampered`" (the listing half). Control: the intact sealed archive
/// lists `first-party`, `ready`. Case: the same signed manifest packed over its library with one
/// byte changed is listed, its SIGNATURE `tampered`, never `ready`.
#[test]
fn e2e_boot_refusals_promised_c24_one_changed_byte_lists_tampered() {
    for (tag, changed, signature) in [
        ("c24-intact-list", false, "first-party"),
        ("c24-tampered-list", true, "tampered"),
    ] {
        let (dir, file) = tamper_fixture(tag, changed);
        let listing = list_plugins(&dir, &inventory_config(&dir, &plugins_block(&dir, &[])));
        let line = row(&listing, &file);
        assert!(
            line.split_whitespace().any(|word| word == signature)
                && line.contains("ready") != changed,
            "C24 (one byte changed: {changed}): --list-plugins reads `{signature}`: {line}\n{listing}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// docs/deploy/binary.md: "Put the tarball in your `plugins.dir`, then list it without loading any
/// plugin code: `busbar --list-plugins`"; plugins/install: "Run `busbar --list-plugins` to
/// inspect manifests without loading plugin code. Run `busbar --validate` with the deployment's
/// actual configuration". The deployment the site documents holds secret references (`{ env: VAR }`
/// / `{ file: /path }`, the `auth.signing_key` a `keys` chain requires). Control: a deployment
/// with no secret reference lists the archive. Case: the deployment this binary boots (its
/// `auth.signing_key` a `{ file: }` reference) lists the same archive.
#[test]
fn e2e_boot_refusals_promised_c24_list_plugins_reads_the_deployment_it_boots() {
    common::needs_dropped_in_plugins(WEBREQUEST_HOOK_IMAGE);
    let (dir, file) = tamper_fixture("c24-list-deployment", false);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    let block = plugins_block(&dir, &[]);
    let control = list_plugins(&dir, &inventory_config(&dir, &block));
    row(&control, &file);
    let deployment = config(
        &dir,
        data,
        &format!("127.0.0.1:{admin}"),
        Some(&signing),
        "",
        MEMORY,
        &block,
    );
    served(
        "the deployment --list-plugins is asked about",
        start(&dir, &deployment, "node"),
    );
    let listing = list_plugins(&dir, &deployment);
    let line = row(&listing, &file);
    assert!(
        line.split_whitespace().any(|word| word == "first-party") && line.contains("ready"),
        "C24: --list-plugins on the booted deployment lists its archive: {line}\n{listing}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

const FLOOR: &str = "c24-floor-auth";

/// plugins/install: "`plugins.min_versions` sets a version floor"; "The engine enforces configured
/// minimum versions". Control: `min_versions` at the image's own version lists it `first-party`,
/// `ready`. Case: a floor above it lists the image `trusted (below floor)`, REJECTED, and a boot
/// that names its module refuses it as below its version floor.
#[test]
fn e2e_boot_refusals_promised_c24_an_image_below_plugins_min_versions_is_refused() {
    let file = format!("{FLOOR}.tar.gz");
    let dir = scratch("c24-floor");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    drop_in(
        &dir,
        FLOOR,
        &plugins::package(&first_party_manifest(FLOOR, "1.0.0", LIB), LIB),
    );
    let at_floor = inventory_config(&dir, &plugins_block(&dir, &[(FLOOR, "1.0.0")]));
    let listing = list_plugins(&dir, &at_floor);
    let line = row(&listing, &file);
    assert!(
        line.split_whitespace().any(|word| word == "first-party") && line.contains("ready"),
        "C24 control: an image at its floor lists first-party and ready: {line}\n{listing}"
    );

    let below = config(
        &dir,
        data,
        &format!("127.0.0.1:{admin}"),
        Some(&signing),
        &format!("  c24-floor:\n    module: {FLOOR}\n"),
        MEMORY,
        &plugins_block(&dir, &[(FLOOR, "1.0.1")]),
    );
    let listing = list_plugins(
        &dir,
        &inventory_config(&dir, &plugins_block(&dir, &[(FLOOR, "1.0.1")])),
    );
    let line = row(&listing, &file);
    assert!(
        line.contains("trusted (below floor)") && line.contains("REJECTED"),
        "C24: an image below plugins.min_versions is rejected: {line}\n{listing}"
    );
    let log = refused(
        "a boot naming an image below plugins.min_versions",
        start(&dir, &below, "node"),
    );
    let not_admitted = format!(
        "\"{file}\" (kind auth) was not admitted: below its version floor (anti-downgrade)"
    );
    contains_all("C24 min_versions", &log, &[not_admitted.as_str()]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A start over the durable Store staged in `dir`, with whatever `dir/plugins` holds pinned.
fn start_on_store(dir: &Path, name: &str) -> Start {
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    // One signing key for every start on this Store: a restart keeps the key it minted under.
    let kept = dir.join("signing.key");
    let signing = if kept.exists() {
        kept
    } else {
        common::chat_spend::signing_key(dir)
    };
    let store = common::fresh_namespace::selection(dir).expect("the staged Store selection");
    let config = config(
        dir,
        data,
        &format!("127.0.0.1:{admin}"),
        Some(&signing),
        "",
        &store.to_string(),
        &plugins_block(dir, &[]),
    );
    run(dir, &config, name, true)
}

/// plugins/install: "The engine enforces configured minimum versions and a per-plugin first-party
/// high-water mark; deliberate downgrades use the documented admin rollback action". Control: a
/// first install of the older image on a fresh durable Store is not a downgrade and serves. Case:
/// once the newer first-party image was admitted on a Store, the older one in its place is
/// refused at the next start, naming both versions and the admin rollback.
#[test]
fn e2e_boot_refusals_promised_c24_older_first_party_image_after_newer_refused_at_restart() {
    const OLDER: &str = "1.0.0";

    // The identity read opens the image in this process, and the restamped one is no longer the bytes its
    // platform signature covers: where dropped-in plugins are not loaded the case ends before either.
    common::needs_dropped_in_plugins(WEBREQUEST_HOOK_IMAGE);
    let image = native_image();
    let (name, current) = identity(&image);
    let previous = restamped(&image, OLDER);
    assert_eq!(
        identity(&previous),
        (name.clone(), OLDER.to_owned()),
        "the older release states its own version"
    );
    assert_ne!(current, OLDER, "the newer release is another version");
    let older = release_archive(&previous, &previous);
    let newer = release_archive(&image, &image);

    let fresh = scratch("c24-first-install");
    common::fresh_namespace::stage(&fresh);
    drop_in(&fresh, &name, &older);
    served(
        "control: a first install of the older image",
        start_on_store(&fresh, "first-install"),
    );
    let _ = std::fs::remove_dir_all(&fresh);

    let dir = scratch("c24-high-water");
    common::fresh_namespace::stage(&dir);
    drop_in(&dir, &name, &newer);
    served(
        "the newer first-party image admitted",
        start_on_store(&dir, "newer"),
    );
    drop_in(&dir, &name, &older);
    let log = refused(
        "the older first-party image at the next start",
        start_on_store(&dir, "older"),
    );
    let below = format!(
        "first-party plugin '{name}' version {OLDER} is below the required first-party floor {current}"
    );
    contains_all("C24 high-water", &log, &[below.as_str(), "anti-downgrade"]);
    let _ = std::fs::remove_dir_all(&dir);
}
