// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use busbar_kernel::admission::{Judged, PluginAdmission as _, Refusal};

use crate::root::admission::ADMISSION;
use crate::root::loader::sign::{sign, Manifest, SigningKey};

async fn isolated_card_case(name: &str) -> bool {
    const CHILD: &str = "BUSBAR_NATIVE_CARD_FIXTURE_CHILD";
    let module = module_path!().split_once("::").unwrap().1;
    let test = format!("{module}::{name}");
    let witness = format!("native card fixture entered: {test}");
    if std::env::var(CHILD).ok().as_deref() == Some(test.as_str()) {
        println!("{witness}");
        return true;
    }
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        tokio::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test, "--nocapture"])
            .env(CHILD, &test)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("the isolated native fixture timed out")
    .expect("the isolated native fixture starts");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains(&witness),
        "{stdout}\n{stderr}"
    );
    false
}

/// A case that serves more than one admission deployment: each serving is a phase, run in an
/// isolated child of its own (a deployment boots once per process). In the parent every phase
/// runs in turn and `None` is returned; in a phase child its phase is returned.
async fn isolated_card_phase(name: &str, phases: &[&'static str]) -> Option<&'static str> {
    const CHILD: &str = "BUSBAR_NATIVE_CARD_FIXTURE_CHILD";
    let module = module_path!().split_once("::").unwrap().1;
    let test = format!("{module}::{name}");
    let running = std::env::var(CHILD).ok();
    for &phase in phases {
        let witness = format!("native card fixture entered: {test} phase {phase}");
        let tag = format!("{test}#{phase}");
        if running.as_deref() == Some(tag.as_str()) {
            println!("{witness}");
            return Some(phase);
        }
    }
    for &phase in phases {
        let witness = format!("native card fixture entered: {test} phase {phase}");
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(120),
            tokio::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &test, "--nocapture"])
                .env(CHILD, format!("{test}#{phase}"))
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("the isolated native fixture timed out")
        .expect("the isolated native fixture phase starts");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains(&witness),
            "phase {phase}: {stdout}\n{stderr}"
        );
    }
    None
}

fn tmp_plugins_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);

    static PROC_TOKEN: std::sync::OnceLock<u128> = std::sync::OnceLock::new();
    let token = PROC_TOKEN.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    });
    let d = std::env::temp_dir().join(format!(
        "busbar-root-plugin-admin-{}-{token:x}-{n}-{tag}",
        std::process::id(),
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn test_manifest(name: &str, alias: &str, publisher: &str, version: &str) -> Manifest {
    Manifest {
        name: name.into(),
        alias: alias.into(),
        kind: "store".into(),
        version: version.into(),
        publisher: publisher.into(),
        abi_version: crate::root::loader::supported_abi("store").expect("store abi"),
        sha256: String::new(),
        signature: String::new(),
        description: String::new(),
        homepage: String::new(),
        license: String::new(),
        needs: Default::default(),
        settings_schema: None,
        schema_derived: false,
        host: None,
        declares: Default::default(),
        statement: None,
        former_names: Vec::new(),
    }
}

fn unsigned_tarball(mut m: Manifest, lib: &[u8]) -> Vec<u8> {
    m.sha256 = crate::root::loader::sign::sha256_hex(lib);
    crate::root::loader::tarball::package(&m, "lib.so", lib).unwrap()
}

fn signed_tarball(key: &SigningKey, m: Manifest, lib: &[u8]) -> Vec<u8> {
    let m = sign(key, m, lib);
    crate::root::loader::tarball::package(&m, "lib.so", lib).unwrap()
}

fn admin_test_tarball(name: &str, alias: &str) -> Vec<u8> {
    admin_test_tarball_versioned(name, alias, "1.0.0")
}

fn admin_test_tarball_versioned(name: &str, alias: &str, version: &str) -> Vec<u8> {
    let lib = format!("junk library bytes for {name} {version} (never dlopened)").into_bytes();
    unsigned_tarball(test_manifest(name, alias, "acme", version), &lib)
}

fn admin_test_tarball_kind(name: &str, alias: &str, kind: &str) -> Vec<u8> {
    let lib = format!("junk library bytes for {name} (never dlopened)").into_bytes();
    let mut m = test_manifest(name, alias, "acme", "1.0.0");
    m.kind = kind.into();
    m.abi_version = crate::root::loader::supported_abi(kind).unwrap_or(1);
    unsigned_tarball(m, &lib)
}

fn strict_posture() -> busbar_kernel::config::PluginsCfg {
    busbar_kernel::config::PluginsCfg::default()
}

fn unsigned_ok_posture() -> busbar_kernel::config::PluginsCfg {
    let mut cfg = busbar_kernel::config::PluginsCfg::default();
    cfg.trust.allow_untrusted = true;
    cfg
}

fn publisher_posture(name: &str, key: &SigningKey) -> busbar_kernel::config::PluginsCfg {
    let mut cfg = busbar_kernel::config::PluginsCfg::default();
    cfg.trust.publishers = vec![busbar_kernel::config::PluginPublisher {
        name: name.into(),
        plugins: [
            "acme-store-x",
            "acme-store-disk",
            "acme-store-kv",
            "other-store-kv",
            "acme-store-s",
            "acme-store-anchor",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
        keys: vec![busbar_kernel::config::PluginPublisherKey {
            public_key: hex::encode(key.verifying_key().to_bytes()),
            revoked: false,
        }],
    }];
    cfg
}

async fn serve_admission(
    dir: PathBuf,
    cfg: busbar_kernel::config::PluginsCfg,
    registry: Option<Arc<dyn busbar_contract::plugin_rows::PluginRows>>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    serve_admission_with_inputs(dir, cfg, registry, None).await
}

/// The admission deployment, booted in the production order and served on its native listeners
/// (`distribution::rig::native_admin`): the operator credential is judged by the native admin
/// authority on the `admin_listen` listener, as at boot. An App served by `build_router` under a
/// plain `axum::serve` has no native admin authority, so its operator credential answers 401.
///
/// The deployment boots once per process (each case runs in an isolated child, a case that
/// serves twice runs each serving in a phase child of its own) and serves for the rest of it.
/// The admission under test reads `dir` under the posture `cfg`, set on the built App as the
/// previous fixture set them.
async fn serve_admission_with_inputs(
    dir: PathBuf,
    cfg: busbar_kernel::config::PluginsCfg,
    registry: Option<Arc<dyn busbar_contract::plugin_rows::PluginRows>>,
    disk_paths: Option<(PathBuf, PathBuf)>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    crate::dist_root_install::install();
    // The deployment boots on its linked images alone (its Store is the linked one), as the
    // previous fixture did; the admission under test reads `dir` under `cfg` once it serves.
    let boot_plugins = busbar_kernel::config::PluginsCfg {
        enabled: false,
        ..Default::default()
    };
    let operator = crate::distribution::rig::native_admin::bind_operator(&boot_plugins);
    let module = crate::root::test_plugins::linked_store_module();
    let settings: serde_json::Value = serde_json::from_str(
        &std::env::var("BUSBAR_GOVERNANCE_TEST_STORE_SETTINGS").unwrap_or_else(|_| "{}".into()),
    )
    .expect("actual store settings are JSON");
    let document = serde_json::json!({
        "providers": {},
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": {"chain": [], "admin_auth": [operator]},
        "store": {"module": module, "settings": settings},
        "advanced": {}
    });
    let mut serving =
        crate::distribution::rig::native_admin::AdminServing::new(document, boot_plugins);
    if disk_paths.is_none() {
        serving = serving.without_overlay();
    }
    let serving = serving.edit(move |app| {
        app.governance
            .as_ref()
            .expect("the configured admission Store")
            .set_signing_key(Some(
                busbar_kernel::governance::signing::TokenSigner::from_secret_bytes(
                    &[9u8; 32],
                    busbar_kernel::governance::signing::DEFAULT_KID,
                ),
            ));
        app.plugins_dir = dir;
        app.plugins_cfg = cfg;
        app.plugin_admission = Some(&ADMISSION);
        if let Some(registry) = registry {
            app.plugin_registry = registry;
        }
        if let Some((config, providers)) = disk_paths {
            app.config_path = Some(config);
            app.providers_path = Some(providers);
        }
    });
    let (addr, handle, kept) = crate::distribution::rig::native_admin::serve(serving)
        .await
        .into_parts();
    // The deployment serves until this isolated process exits.
    std::mem::forget(kept);
    (addr, handle)
}

async fn serve_with_plugins_dir(
    dir: PathBuf,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    serve_admission(dir, unsigned_ok_posture(), None).await
}

async fn serve_with_plugins_dir_and_registry(
    dir: PathBuf,
    registry: Arc<dyn busbar_contract::plugin_rows::PluginRows>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    serve_admission(dir, unsigned_ok_posture(), Some(registry)).await
}

fn scanned_registry(dir: &std::path::Path) -> Arc<dyn busbar_contract::plugin_rows::PluginRows> {
    let policy = crate::root::loader::sign::TrustPolicy {
        allow_untrusted: true,
        ..Default::default()
    };
    let registry = crate::root::loader::scan_and_validate(dir, &policy).unwrap();
    Arc::new(registry)
}

/// The upload body `POST /plugins` and `POST /plugins/inspect` take, by the admin contract's field
/// names (typed here so no field is spelled as a string).
#[derive(serde::Serialize)]
struct Upload<'a> {
    file: &'a str,
    tarball_b64: String,
}

impl<'a> Upload<'a> {
    fn of(file: &'a str, tarball: &[u8]) -> serde_json::Value {
        Self::raw(
            file,
            base64::engine::general_purpose::STANDARD.encode(tarball),
        )
    }

    fn raw(file: &'a str, tarball_b64: impl Into<String>) -> serde_json::Value {
        serde_json::to_value(Upload {
            file,
            tarball_b64: tarball_b64.into(),
        })
        .expect("an upload body serializes")
    }
}

fn file_of(row: &serde_json::Value) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Filed {
        file: Option<String>,
    }
    serde_json::from_value::<Filed>(row.clone()).ok()?.file
}

/// The install view's trust evidence, by the admin contract's names (`PluginTrustView`).
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustShape {
    signature_present: bool,
    key_fingerprint: Option<String>,
    verdict: String,
    keys_doc_version: Option<u64>,
}

/// The install view's fields, by the admin contract's names (`PluginInstallView`): what a successful
/// `POST /plugins` answers. No field more, none fewer, each of its type.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallShape {
    file: String,
    interface_version: u32,
    name: String,
    note: String,
    publisher: String,
    trust: TrustShape,
    version: String,
}

/// The install view of an unsigned `acme` upload admitted under `allow_untrusted`, held to its shape.
fn assert_install_shape(v: &serde_json::Value) {
    let keys = |object: &serde_json::Value| {
        let mut keys: Vec<String> = object
            .as_object()
            .unwrap_or_else(|| panic!("an object: {object}"))
            .keys()
            .cloned()
            .collect();
        keys.sort();
        keys
    };
    assert_eq!(
        keys(v),
        [
            "file",
            "interface_version",
            "name",
            "note",
            "publisher",
            "trust",
            "version"
        ],
        "the install view's fields: {v}"
    );
    assert_eq!(
        keys(&v["trust"]),
        [
            "key_fingerprint",
            "keys_doc_version",
            "signature_present",
            "verdict"
        ],
        "the install view's trust fields: {v}"
    );
    let typed: InstallShape = serde_json::from_value(v.clone())
        .unwrap_or_else(|e| panic!("the install view's field types: {e}: {v}"));
    assert_eq!(typed.publisher, "acme", "{v}");
    assert_eq!(typed.version, "1.0.0", "{v}");
    assert!(typed.interface_version > 0, "{v}");
    assert!(!typed.file.is_empty() && !typed.name.is_empty(), "{v}");
    assert!(!typed.note.is_empty(), "{v}");
    assert!(!typed.trust.signature_present, "an unsigned upload: {v}");
    assert_eq!(typed.trust.verdict, "unverified", "{v}");
    assert_eq!(
        typed.trust.key_fingerprint, None,
        "no fingerprint is named for an unverified upload: {v}"
    );
    assert_eq!(typed.trust.keys_doc_version, None, "{v}");
}

fn linked_store_key() -> &'static str {
    crate::dist_root_install::install();
    crate::root::test_plugins::linked_store_module()
}

async fn install(
    addr: std::net::SocketAddr,
    file: &str,
    tarball: &[u8],
) -> (u16, serde_json::Value) {
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/admin/plugins"))
        .header("authorization", "Bearer admintok")
        .json(&Upload::of(file, tarball))
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(serde_json::Value::Null))
}

async fn inspect(addr: std::net::SocketAddr, tarball: &[u8]) -> (u16, serde_json::Value) {
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/admin/plugins/inspect"))
        .header("authorization", "Bearer admintok")
        .json(&Upload::of("candidate.tar.gz", tarball))
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(serde_json::Value::Null))
}

async fn store_catalog(addr: std::net::SocketAddr) -> Vec<serde_json::Value> {
    let list: serde_json::Value = reqwest::Client::new()
        .get(format!("http://{addr}/api/v1/admin/plugins?type=store"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    list["items"].as_array().unwrap().clone()
}

fn message(body: &serde_json::Value) -> &str {
    body["error"]["message"].as_str().unwrap_or("")
}

fn reason(body: &serde_json::Value) -> &str {
    body["error"]["reason"].as_str().unwrap_or("")
}

#[tokio::test]
async fn inspect_previews_a_trusted_candidate_without_installing() {
    if !isolated_card_case("inspect_previews_a_trusted_candidate_without_installing").await {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("inspect-ok");
    let mut m = test_manifest("acme-store-preview", "preview", "acme", "1.0.0");
    m.kind = "secret".into();
    m.abi_version = crate::root::loader::supported_abi("secret").expect("secret abi");
    m.settings_schema = Some(
        serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {"key": {"type": "string", "x-busbar-secret": true}},
        })
        .to_string(),
    );
    let tarball = unsigned_tarball(m, b"lib bytes");
    let (addr, handle) = serve_admission(dir.clone(), unsigned_ok_posture(), None).await;

    let (status, v) = inspect(addr, &tarball).await;
    assert_eq!(status, 200, "inspect succeeds: {v}");
    assert_eq!(v["name"], "acme-store-preview");
    assert_eq!(v["version"], "1.0.0");
    assert_eq!(v["kind"], "secret");
    assert_eq!(v["trust"]["verdict"], "unverified");
    assert_eq!(v["source"], "manifest");
    assert_eq!(v["schema_error"], serde_json::Value::Null);
    assert!(
        v["schema"].is_object(),
        "schema round-trips as real JSON: {v}"
    );

    assert_eq!(v["restart_required_default"], true);

    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "inspect must not write anything to disk"
    );
    handle.abort();
}

#[tokio::test]
async fn inspect_reports_rejected_trust_rather_than_erroring() {
    if !isolated_card_case("inspect_reports_rejected_trust_rather_than_erroring").await {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("inspect-rejected");
    let tarball = unsigned_tarball(
        test_manifest("acme-store-untrusted", "untrusted", "acme", "1.0.0"),
        b"lib bytes",
    );

    let (addr, handle) = serve_admission(dir, strict_posture(), None).await;

    let (status, v) = inspect(addr, &tarball).await;
    assert_eq!(status, 200, "inspect still succeeds: {v}");
    assert_eq!(v["trust"]["verdict"], "rejected");
    assert_eq!(v["name"], "acme-store-untrusted");
    handle.abort();
}

#[tokio::test]
async fn inspect_rejects_invalid_tarball() {
    if !isolated_card_case("inspect_rejects_invalid_tarball").await {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("inspect-garbage");
    let (addr, handle) = serve_admission(dir, unsigned_ok_posture(), None).await;
    let (status, b) = inspect(addr, b"not a tarball at all").await;
    assert_eq!(status, 400, "{b}");
    assert_eq!(b["error"]["code"], "invalid_request");
    handle.abort();
}

#[tokio::test]
async fn install_rejects_invalid_tarball() {
    if !isolated_card_case("install_rejects_invalid_tarball").await {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("nontarball");
    let (addr, handle) = serve_admission(dir.clone(), unsigned_ok_posture(), None).await;
    let (status, b) = install(addr, "x.tar.gz", b"garbage, not a tarball").await;
    assert_eq!(
        status, 400,
        "non-tarball bytes must fail structural validation: {b}"
    );
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    handle.abort();
}

#[tokio::test]
async fn install_rejects_signed_but_malformed_manifest() {
    if !isolated_card_case("install_rejects_signed_but_malformed_manifest").await {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("malformed");
    let key = SigningKey::from_bytes(&[5u8; 32]);
    let mut m = test_manifest("acme-store-x", "x", "acme", "1.0.0");
    m.kind = "widget".into();
    let tarball = signed_tarball(&key, m, b"lib bytes");
    let (addr, handle) = serve_admission(dir.clone(), publisher_posture("acme", &key), None).await;
    let (status, b) = install(addr, "x.tar.gz", &tarball).await;
    assert!(
        status == 400 && message(&b).contains("kind"),
        "got {status} {b}"
    );
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    handle.abort();
}

#[tokio::test]
async fn install_strict_posture_rejects_unsigned() {
    if !isolated_card_case("install_strict_posture_rejects_unsigned").await {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("strict");
    let lib = b"\x7fELF junk that would crash if ever dlopened";
    let tarball = unsigned_tarball(test_manifest("acme-store-x", "x", "acme", "1.0.0"), lib);
    let (addr, handle) = serve_admission(dir.clone(), strict_posture(), None).await;
    let (status, b) = install(addr, "x.tar.gz", &tarball).await;
    assert!(
        status == 409
            && (message(&b).contains("allow_untrusted") || message(&b).contains("allow_untrusted")),
        "the rejection names the opt-in flag: {status} {b}"
    );
    assert_eq!(b["error"]["code"], "conflict", "{b}");
    assert_eq!(
        reason(&b),
        "untrusted_upload",
        "a trust-policy refusal of an upload carries the declared reason: {b}"
    );
    assert_eq!(
        message(&b),
        "plugin rejected by the trust policy: manifest carries no signature; set \
         plugins.trust.allow_untrusted=true only to permit unverified code",
        "the released refusal text is unchanged: {b}"
    );
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    handle.abort();
}

fn sealed_tarball_expiring(expires: u64) -> Vec<u8> {
    use crate::root::loader::release_trust::{
        wire, KeysDoc, ReleaseKey, Role, Target, TargetsDoc, PLUGINS_ROLE, PLUGIN_TARGET,
    };
    use crate::root::loader::sign::{canonical_manifest_bytes, sha256_hex, FIRST_PARTY_PUBLISHER};
    let (root, signer) = (
        crate::dist_root_install::release_key(),
        SigningKey::from_bytes(&[0x32; 32]),
    );
    let envelope = |signed: busbar_contract::json::Value, by: &SigningKey| {
        use crate::root::loader::sign::Signer as _;
        let bytes = wire::canonical(&signed).unwrap();
        let id = wire::key_id(&ReleaseKey::Ed25519(by.verifying_key()));
        wire::write_envelope(&signed, &[(id, by.sign(&bytes).to_bytes().to_vec())]).unwrap()
    };
    let lib = b"\x7fELF sealed, never dlopened";
    let mut m = test_manifest(
        "busbar-store-sealed",
        "sealed",
        FIRST_PARTY_PUBLISHER,
        "1.6.0",
    );
    m.sha256 = sha256_hex(lib);
    let canonical = canonical_manifest_bytes(&m);
    let signer_key = ReleaseKey::Ed25519(signer.verifying_key());
    let signer_id = wire::key_id(&signer_key);
    let keys = wire::keys_signed(&KeysDoc {
        version: 1,
        expires,
        keys: [(signer_id.clone(), signer_key)].into(),
        roles: [(
            PLUGINS_ROLE.to_string(),
            Role {
                keyids: vec![signer_id],
                threshold: 1,
            },
        )]
        .into(),
        ..KeysDoc::default()
    });
    let targets = wire::targets_signed(&TargetsDoc {
        role: PLUGINS_ROLE.into(),
        version: 1,
        expires,
        targets: vec![Target {
            name: m.name.clone(),
            version: m.version.clone(),
            target: PLUGIN_TARGET.into(),
            sha256: sha256_hex(&canonical),
            length: canonical.len() as u64,
            attest: None,
        }],
    });
    m.signature = wire::write_seal(&envelope(keys, &root), &envelope(targets, &signer)).unwrap();
    crate::root::loader::tarball::package(&m, "lib.so", lib).unwrap()
}

#[tokio::test]
async fn install_refuses_a_plugin_whose_release_seal_has_expired() {
    if !isolated_card_case("install_refuses_a_plugin_whose_release_seal_has_expired").await {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("expired-seal");
    let tarball = sealed_tarball_expiring(1_600_000_000);
    let (addr, handle) = serve_admission(dir.clone(), strict_posture(), None).await;
    let (status, b) = install(addr, "sealed.tar.gz", &tarball).await;
    assert!(
        status == 409
            && message(&b).contains("(keys-expired)")
            && message(&b).contains("expired at"),
        "an expired seal is refused, explained: {status} {b}"
    );
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    handle.abort();
}

#[test]
fn rollback_resolves_a_trusted_below_floor_target_and_merges_pins() {
    let dir = tmp_plugins_dir("rollback-ok");
    let acme = SigningKey::from_bytes(&[11u8; 32]);

    let mut cfg = publisher_posture("acme", &acme);
    cfg.min_versions
        .insert("acme-store-x".to_string(), "2.0.0".to_string());

    let lib = b"prior artifact bytes";
    let tarball = signed_tarball(
        &acme,
        test_manifest("acme-store-x", "x", "acme", "1.4.0"),
        lib,
    );
    std::fs::write(dir.join("old.tar.gz"), &tarball).unwrap();

    let install_err = ADMISSION
        .admit_upload(&dir, "old.tar.gz", &tarball, &cfg)
        .unwrap_err();
    assert!(
        matches!(
            install_err,
            Refusal::Untrusted(ref m) if m.starts_with("plugin rejected by the trust policy")
        ),
        "automatic install of a below-floor artifact is a trust refusal, got {install_err:?}"
    );

    let manifest = ADMISSION
        .rollback_target("old.tar.gz", &tarball, &cfg)
        .expect("rollback resolves the trusted below-floor target");
    assert_eq!(manifest.name, "acme-store-x");
    assert_eq!(manifest.version, "1.4.0");
}

#[test]
fn rollback_is_fail_closed_on_absent_or_untrusted_target() {
    let lib = b"unsigned prior artifact";
    let tarball = unsigned_tarball(test_manifest("acme-store-x", "x", "acme", "1.4.0"), lib);
    let err = ADMISSION
        .rollback_target("unsigned.tar.gz", &tarball, &strict_posture())
        .unwrap_err();
    assert!(
        matches!(
            err,
            Refusal::Untrusted(ref m) if m.contains("is not loadable under the trust policy")
        ),
        "an untrusted rollback target is a trust refusal (a rollback never launders trust), got \
         {err:?}"
    );
}

#[tokio::test]
async fn catalog_does_not_dlopen_an_untrusted_plugin() {
    if !isolated_card_case("catalog_does_not_dlopen_an_untrusted_plugin").await {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("untrusted-catalog");
    let lib = b"\x7fELF definitely not a loadable library";
    let tarball = unsigned_tarball(
        test_manifest("acme-store-evil", "evil", "acme", "1.0.0"),
        lib,
    );
    std::fs::write(dir.join("evil.tar.gz"), &tarball).unwrap();
    let (addr, handle) = serve_admission(dir, strict_posture(), None).await;

    let cat = store_catalog(addr).await;
    let row = cat
        .iter()
        .find(|p| p["target"] == "evil.tar.gz")
        .expect("the untrusted plugin is listed in the catalog");
    assert_eq!(
        row["trust"]["verdict"], "rejected",
        "an unsigned plugin under the strict default posture is reported rejected"
    );
    assert_eq!(row["valid"], false, "and it is not loadable");
    assert!(
        row["error"].as_str().is_some_and(|e| e.contains("SKIPPED")),
        "the exact skip reason is surfaced: {:?}",
        row["error"]
    );
    handle.abort();
}

#[tokio::test]
async fn install_signed_is_trusted() {
    if !isolated_card_case("install_signed_is_trusted").await {
        return;
    }
    crate::dist_root_install::install();
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let lib = b"signed lib bytes";
    let tarball = signed_tarball(
        &key,
        test_manifest("acme-store-disk", "acmedisk", "acme", "2.1.0"),
        lib,
    );
    let dir = tmp_plugins_dir("signed");
    let (addr, handle) = serve_admission(dir.clone(), publisher_posture("acme", &key), None).await;

    let (status, view) = install(addr, "acme.tar.gz", &tarball).await;
    assert_eq!(
        status, 201,
        "a signed, allowlisted upload installs under the strict posture: {view}"
    );
    assert_eq!(view["trust"]["verdict"], "trusted");
    assert_eq!(view["trust"]["signature_present"], true);
    assert_eq!(
        view["trust"]["key_fingerprint"],
        crate::root::loader::release_trust::wire::key_id(
            &crate::root::loader::sign::ReleaseKey::Ed25519(key.verifying_key())
        )
    );
    assert!(view["trust"]["keys_doc_version"].is_null());
    assert_eq!(view["publisher"], "acme");
    assert_eq!(view["version"], "2.1.0");
    assert_eq!(view["name"], "acme-store-disk");

    let cat = store_catalog(addr).await;
    let row = cat
        .iter()
        .find(|p| p["loader"] == "dynamic-library")
        .expect("dynamic plugin");
    assert_eq!(row["trust"]["verdict"], "trusted");
    assert_eq!(row["publisher"], "acme");
    assert_eq!(row["version"], "2.1.0");
    assert_eq!(row["name"], "acme-store-disk");
    handle.abort();
}

#[tokio::test]
async fn install_downgraded_version_is_rejected_by_floor() {
    if !isolated_card_case("install_downgraded_version_is_rejected_by_floor").await {
        return;
    }
    crate::dist_root_install::install();
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let lib = b"lib bytes";
    let mut cfg = publisher_posture("acme", &key);
    cfg.min_versions
        .insert("acme-store-disk".to_string(), "2.0.0".to_string());
    let dir = tmp_plugins_dir("downgrade");
    let (addr, handle) = serve_admission(dir.clone(), cfg, None).await;

    let old = signed_tarball(
        &key,
        test_manifest("acme-store-disk", "acmedisk", "acme", "1.9.0"),
        lib,
    );
    let (status, b) = install(addr, "old.tar.gz", &old).await;
    assert!(
        status == 409 && message(&b).contains("anti-downgrade"),
        "got {status} {b}"
    );
    assert_eq!(
        reason(&b),
        "untrusted_upload",
        "an anti-downgrade floor refusal is the trust policy's: {b}"
    );
    assert!(!dir.join("old.tar.gz").exists());

    let cur = signed_tarball(
        &key,
        test_manifest("acme-store-disk", "acmedisk", "acme", "2.1.0"),
        lib,
    );
    let (status, view) = install(addr, "cur.tar.gz", &cur).await;
    assert_eq!(
        status, 201,
        "a signed release at/above the floor installs: {view}"
    );
    assert_eq!(view["trust"]["verdict"], "trusted");
    assert_eq!(view["version"], "2.1.0");
    handle.abort();
}

#[tokio::test]
async fn install_unknown_publisher_rejected() {
    if !isolated_card_case("install_unknown_publisher_rejected").await {
        return;
    }
    crate::dist_root_install::install();
    let key = SigningKey::from_bytes(&[3u8; 32]);
    let tarball = signed_tarball(
        &key,
        test_manifest("stranger-store-x", "strangerx", "stranger", "1.0.0"),
        b"lib",
    );
    let dir = tmp_plugins_dir("unknownpub");
    let (addr, handle) = serve_admission(dir.clone(), strict_posture(), None).await;
    let (status, b) = install(addr, "x.tar.gz", &tarball).await;
    assert_eq!(status, 409, "{b}");
    assert_eq!(b["error"]["code"], "conflict", "{b}");
    assert_eq!(reason(&b), "untrusted_upload", "{b}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    handle.abort();
}

#[tokio::test]
async fn install_alias_conflict_is_rejected() {
    if !isolated_card_case("install_alias_conflict_is_rejected").await {
        return;
    }
    crate::dist_root_install::install();
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let dir = tmp_plugins_dir("conflict");
    let (addr, handle) = serve_admission(dir.clone(), publisher_posture("acme", &key), None).await;

    let first = signed_tarball(
        &key,
        test_manifest("acme-store-kv", "kv", "acme", "1.0.0"),
        b"lib a",
    );
    let (status, b) = install(addr, "first.tar.gz", &first).await;
    assert_eq!(status, 201, "first install: {b}");

    let clash = signed_tarball(
        &key,
        test_manifest("other-store-kv", "kv", "acme", "1.0.0"),
        b"lib b",
    );
    let (status, b) = install(addr, "clash.tar.gz", &clash).await;
    assert!(
        status == 409
            && message(&b).contains("acme-store-kv")
            && message(&b).contains("other-store-kv"),
        "names both plugins: {status} {b}"
    );
    assert_eq!(b["error"]["code"], "conflict", "{b}");
    assert_eq!(
        reason(&b),
        "name_collision",
        "a name/alias collision of a trusted upload carries the declared reason: {b}"
    );
    assert!(!dir.join("clash.tar.gz").exists());

    let upgrade = signed_tarball(
        &key,
        test_manifest("acme-store-kv", "kv", "acme", "1.1.0"),
        b"lib a v2",
    );
    let (status, b) = install(addr, "first.tar.gz", &upgrade).await;
    assert_eq!(status, 201, "same-name overwrite is a legal upgrade: {b}");
    handle.abort();
}

#[test]
fn the_root_admission_classes_an_upload_and_writes_nothing() {
    let dir = tmp_plugins_dir("admission-classes");
    let unsigned = unsigned_tarball(test_manifest("acme-store-u", "u", "acme", "1.0.0"), b"u");
    let admitted = ADMISSION
        .admit_upload(&dir, "u.tar.gz", &unsigned, &unsigned_ok_posture())
        .expect("an unsigned upload is admitted under allow_untrusted");
    assert_eq!(admitted.judged, Judged::Allowed);
    assert!(!admitted.already_served);
    let key = SigningKey::from_bytes(&[13u8; 32]);
    let signed = signed_tarball(
        &key,
        test_manifest("acme-store-s", "s", "acme", "1.0.0"),
        b"s",
    );
    let admitted = ADMISSION
        .admit_upload(&dir, "s.tar.gz", &signed, &publisher_posture("acme", &key))
        .expect("an allowlisted signature is admitted");
    assert_eq!(
        admitted.judged,
        Judged::Trusted {
            publisher: "acme".into()
        }
    );
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
}

#[tokio::test]
async fn test_admin_v1_plugin_install_list_reload_remove() {
    if !isolated_card_case("test_admin_v1_plugin_install_list_reload_remove").await {
        return;
    }
    crate::dist_root_install::install();
    let tarball = admin_test_tarball("acme-store-junk", "junkstore");
    let file = "acme-store-junk.tar.gz";
    let dir = tmp_plugins_dir("http");
    let (addr, handle) = serve_with_plugins_dir(dir.clone()).await;
    let client = reqwest::Client::new();

    let body = Upload::of(file, &tarball);
    let resp = client
        .post(format!("http://{addr}/api/v1/admin/plugins"))
        .header("authorization", "Bearer admintok")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201, "install returns 201 Created");
    let v: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(file_of(&v).as_deref(), Some(file));
    assert_eq!(v["trust"]["verdict"], "unverified");
    assert_eq!(
        v["name"], "acme-store-junk",
        "identity from the signed manifest"
    );
    assert_install_shape(&v);
    assert!(dir.join(file).exists(), "tarball published to disk");

    let unauth = client
        .post(format!("http://{addr}/api/v1/admin/plugins"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    let list: serde_json::Value = client
        .get(format!("http://{addr}/api/v1/admin/plugins?type=store"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items = list["items"].as_array().unwrap();
    let linked_row = items
        .iter()
        .find(|p| p["loader"] == "compiled-in")
        .expect("compiled-in row present");
    assert_eq!(linked_row["name"], linked_store_key());
    let dyn_row = items
        .iter()
        .find(|p| p["loader"] == "dynamic-library")
        .expect("dynamic-library row present");
    assert_eq!(dyn_row["valid"], true);
    assert_eq!(dyn_row["target"], file);
    assert_eq!(dyn_row["name"], "acme-store-junk");

    let reload: serde_json::Value = client
        .post(format!("http://{addr}/api/v1/admin/plugins/reload"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reload["plugins"].as_array().unwrap().len(), 1);

    let del = client
        .delete(format!("http://{addr}/api/v1/admin/plugins/{file}"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(del.status().as_u16(), 204);
    assert!(!dir.join(file).exists(), "tarball removed from disk");

    let del2 = client
        .delete(format!("http://{addr}/api/v1/admin/plugins/{file}"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(del2.status().as_u16(), 404);
    let b: serde_json::Value = del2.json().await.unwrap();
    assert_eq!(b["error"]["code"], "not_found");

    let audit: serde_json::Value = client
        .get(format!("http://{addr}/api/v1/admin/audit"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let actions: Vec<&str> = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    assert!(
        actions.contains(&"plugin.install"),
        "install audited: {actions:?}"
    );
    assert!(
        actions.contains(&"plugin.remove"),
        "remove audited: {actions:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
    handle.abort();
}

#[tokio::test]
async fn test_admin_v1_plugins_type_secret_lists_secret_kind_only() {
    if !isolated_card_case("test_admin_v1_plugins_type_secret_lists_secret_kind_only").await {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("secret");
    let (addr, handle) = serve_with_plugins_dir(dir.clone()).await;
    let client = reqwest::Client::new();

    let (status, _) = install(
        addr,
        "acme-secret-vault.tar.gz",
        &admin_test_tarball_kind("acme-secret-vault", "acmevault", "secret"),
    )
    .await;
    assert_eq!(status, 201, "install must succeed");
    let (status, _) = install(
        addr,
        "acme-store-junk.tar.gz",
        &admin_test_tarball_kind("acme-store-junk", "junkstore", "store"),
    )
    .await;
    assert_eq!(status, 201, "install must succeed");

    let secret_list: serde_json::Value = client
        .get(format!("http://{addr}/api/v1/admin/plugins?type=secret"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret_names: Vec<&str> = secret_list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        secret_names,
        vec!["acme-secret-vault"],
        "type=secret lists ONLY the secret-kind plugin: {secret_list}"
    );
    for row in secret_list["items"].as_array().unwrap() {
        assert_eq!(row["type"], "secret");
    }

    let store_list: serde_json::Value = client
        .get(format!("http://{addr}/api/v1/admin/plugins?type=store"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let store_names: Vec<&str> = store_list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert!(
        store_names.contains(&linked_store_key()) && store_names.contains(&"acme-store-junk"),
        "type=store still lists the compiled-in default + the store plugin: {store_list}"
    );
    assert!(
        !store_names.contains(&"acme-secret-vault"),
        "type=store must NOT leak the secret-kind plugin: {store_list}"
    );

    let _ = std::fs::remove_dir_all(&dir);
    handle.abort();
}

#[tokio::test]
async fn test_admin_v1_plugins_list_row_carries_schema_url() {
    if !isolated_card_case("test_admin_v1_plugins_list_row_carries_schema_url").await {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("schemaurl");

    let schema = serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {"url": {"type": "string"}},
    });
    let lib = b"junk lib bytes for acme-store-schemaurl".to_vec();
    let mut m = test_manifest("acme-store-schemaurl", "schemaurl", "acme", "1.0.0");
    m.settings_schema = Some(schema.to_string());
    let tarball = unsigned_tarball(m, &lib);

    std::fs::write(dir.join("acme-store-schemaurl.tar.gz"), &tarball).unwrap();
    let registry = scanned_registry(&dir);
    let (addr, handle) = serve_with_plugins_dir_and_registry(dir.clone(), registry).await;
    let client = reqwest::Client::new();

    let list: serde_json::Value = client
        .get(format!("http://{addr}/api/v1/admin/plugins?type=store"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let row = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "acme-store-schemaurl")
        .expect("the schema-carrying row is present");
    let schema_url = row["schema_url"].as_str().expect("schema_url is non-null");
    let digest = crate::root::loader::sign::sha256_hex(&tarball);
    assert_eq!(
        schema_url,
        format!(
            "/api/v1/admin/plugins/acme-store-schemaurl.tar.gz/schema?source=installed_archive&expected_archive_sha256={digest}"
        ),
        "the admin-relative URL binds the exact installed archive, never a catalog URL"
    );
    assert_eq!(row["archive_sha256"], digest);
    assert_eq!(row["schema_error"], serde_json::Value::Null);

    let followed: serde_json::Value = client
        .get(format!("http://{addr}{schema_url}"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(followed["schema"], schema);
    assert_eq!(followed["source"], "installed_archive");
    assert_eq!(followed["archive_sha256"], digest);

    let memory_row = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == linked_store_key())
        .expect("compiled-in memory row present");
    assert_eq!(memory_row["schema_url"], serde_json::Value::Null);

    let _ = std::fs::remove_dir_all(&dir);
    handle.abort();
}

/// DES-443 r3 §5: every inspection, POST /plugins/inspect and GET /plugins/{file}/schema, writes one
/// `plugin.inspect` audit row carrying the requesting actor and how it ended (`manifest`: shown from its manifest,
/// never loaded).
#[tokio::test]
async fn each_inspection_is_audited_with_its_actor() {
    if !isolated_card_case("each_inspection_is_audited_with_its_actor").await {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("inspect-audit");
    let mut m = test_manifest("acme-store-audited", "audited", "acme", "1.0.0");
    m.settings_schema = Some(serde_json::json!({"type": "object"}).to_string());
    let tarball = unsigned_tarball(m, b"junk lib bytes for acme-store-audited");
    std::fs::write(dir.join("acme-store-audited.tar.gz"), &tarball).unwrap();
    let registry = scanned_registry(&dir);
    let (addr, handle) = serve_with_plugins_dir_and_registry(dir.clone(), registry).await;
    let client = reqwest::Client::new();

    let (status, body) = inspect(addr, &tarball).await;
    assert_eq!(status, 200, "inspect answers: {body}");
    let digest = crate::root::loader::sign::sha256_hex(&tarball);
    let schema = client
        .get(format!(
            "http://{addr}/api/v1/admin/plugins/acme-store-audited.tar.gz/schema?source=installed_archive&expected_archive_sha256={digest}"
        ))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(schema.status().as_u16(), 200);

    let audit: serde_json::Value = client
        .get(format!("http://{addr}/api/v1/admin/audit"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rows: Vec<&serde_json::Value> = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "plugin.inspect")
        .collect();
    assert_eq!(rows.len(), 2, "one row per inspection: {audit}");
    for row in rows {
        let principal = row["principal"].as_str().unwrap_or("");
        assert!(
            !principal.is_empty() && principal != "anonymous",
            "the row carries the actor: {row}"
        );
        assert_eq!(row["resource"], "plugin:acme-store-audited", "{row}");
        assert_eq!(row["outcome"], "manifest", "{row}");
    }

    let _ = std::fs::remove_dir_all(&dir);
    handle.abort();
}

#[tokio::test]
async fn test_admin_v1_plugins_list_row_carries_file_and_has_schema() {
    if !isolated_card_case("test_admin_v1_plugins_list_row_carries_file_and_has_schema").await {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("file-hasschema");

    let schema = serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {"url": {"type": "string"}},
    });
    let lib_with = b"junk lib bytes for acme-store-filecheck-with".to_vec();
    let mut m_with = test_manifest(
        "acme-store-filecheck-with",
        "filecheckwith",
        "acme",
        "1.0.0",
    );
    m_with.settings_schema = Some(schema.to_string());
    let tarball_with = unsigned_tarball(m_with, &lib_with);

    std::fs::write(
        dir.join("acme-store-filecheck-with-1.0.0.tar.gz"),
        &tarball_with,
    )
    .unwrap();

    let lib_without = b"junk lib bytes for acme-store-filecheck-without".to_vec();
    let tarball_without = unsigned_tarball(
        test_manifest(
            "acme-store-filecheck-without",
            "filecheckwithout",
            "acme",
            "1.0.0",
        ),
        &lib_without,
    );
    std::fs::write(
        dir.join("acme-store-filecheck-without-1.0.0.tar.gz"),
        &tarball_without,
    )
    .unwrap();

    let registry = scanned_registry(&dir);
    let (addr, handle) = serve_with_plugins_dir_and_registry(dir.clone(), registry).await;
    let client = reqwest::Client::new();

    let list: serde_json::Value = client
        .get(format!("http://{addr}/api/v1/admin/plugins?type=store"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items = list["items"].as_array().unwrap();

    let with_row = items
        .iter()
        .find(|p| p["name"] == "acme-store-filecheck-with")
        .expect("the schema-carrying row is present");
    assert_eq!(
        file_of(with_row).as_deref(),
        Some("acme-store-filecheck-with-1.0.0.tar.gz"),
        "`file` is the on-disk artifact filename, not the manifest name"
    );
    assert_eq!(with_row["has_schema"], true);
    assert!(
        with_row["schema_url"].is_string(),
        "sanity: has_schema tracks schema_url"
    );

    let file = file_of(with_row).expect("the row names its file");
    let schema_resp: serde_json::Value = client
        .get(format!(
            "http://{addr}/api/v1/admin/plugins/{}/schema",
            with_row["name"].as_str().unwrap()
        ))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(schema_resp["schema"], schema);
    let delete_status = client
        .delete(format!("http://{addr}/api/v1/admin/plugins/{file}"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(
        delete_status, 204,
        "`file` from the list row is a valid DELETE key"
    );

    let without_row = items
        .iter()
        .find(|p| p["name"] == "acme-store-filecheck-without")
        .expect("the schema-less row is present");
    assert_eq!(
        file_of(without_row).as_deref(),
        Some("acme-store-filecheck-without-1.0.0.tar.gz"),
        "`file` is populated even when the manifest has no schema"
    );
    assert_eq!(without_row["has_schema"], false);
    assert_eq!(without_row["schema_url"], serde_json::Value::Null);

    let memory_row = items
        .iter()
        .find(|p| p["name"] == linked_store_key())
        .expect("compiled-in memory row present");
    assert_eq!(
        file_of(memory_row),
        None,
        "no backing artifact for a compiled-in row"
    );
    assert_eq!(memory_row["has_schema"], false);

    let _ = std::fs::remove_dir_all(&dir);
    handle.abort();
}

#[tokio::test]
async fn test_admin_v1_plugins_inspect_previews_without_installing() {
    if !isolated_card_case("test_admin_v1_plugins_inspect_previews_without_installing").await {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("inspect");
    let (addr, handle) = serve_with_plugins_dir(dir.clone()).await;
    let client = reqwest::Client::new();

    let tarball = admin_test_tarball("acme-store-candidate", "candidate");
    let body = Upload::of("candidate.tar.gz", &tarball);
    let resp = client
        .post(format!("http://{addr}/api/v1/admin/plugins/inspect"))
        .header("authorization", "Bearer admintok")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let v: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(v["name"], "acme-store-candidate");
    assert_eq!(v["version"], "1.0.0");
    assert_eq!(v["kind"], "store");
    assert_eq!(v["source"], "manifest");
    assert_eq!(v["trust"]["verdict"], "unverified");

    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "inspect must never write to plugins.dir"
    );
    let list: serde_json::Value = client
        .get(format!("http://{addr}/api/v1/admin/plugins?type=store"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !list["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "acme-store-candidate"),
        "an inspected candidate must not appear in the catalog: {list}"
    );

    let bad = Upload::raw("x.tar.gz", "not-base64!!");
    let bad_resp = client
        .post(format!("http://{addr}/api/v1/admin/plugins/inspect"))
        .header("authorization", "Bearer admintok")
        .json(&bad)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status().as_u16(), 400);
    let bad_body: serde_json::Value = bad_resp.json().await.unwrap();
    assert_eq!(bad_body["error"]["code"], "invalid_request");

    let malformed_resp = client
        .post(format!("http://{addr}/api/v1/admin/plugins/inspect"))
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .body("not json")
        .send()
        .await
        .unwrap();
    assert_eq!(malformed_resp.status().as_u16(), 400);

    let unauth = client
        .post(format!("http://{addr}/api/v1/admin/plugins/inspect"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    let _ = std::fs::remove_dir_all(&dir);
    handle.abort();
}

#[tokio::test]
async fn test_admin_v1_plugin_schema_round_trips_from_manifest() {
    let Some(phase) = isolated_card_phase(
        "test_admin_v1_plugin_schema_round_trips_from_manifest",
        &["manifest", "rescanned", "corrupt"],
    )
    .await
    else {
        return;
    };
    crate::dist_root_install::install();
    let schema = serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "url": {"type": "string", "x-busbar-secret": true},
        },
        "required": ["url"],
    });
    let lib = b"junk library bytes for acme-store-withschema (never dlopened)".to_vec();
    let mut m = test_manifest("acme-store-withschema", "withschema", "acme", "1.0.0");
    m.settings_schema = Some(schema.to_string());
    let tarball = unsigned_tarball(m, &lib);
    let file = "acme-store-withschema.tar.gz";
    let client = reqwest::Client::new();

    match phase {
        "manifest" => {
            let dir = tmp_plugins_dir("schema");
            std::fs::write(dir.join(file), &tarball).unwrap();
            let registry = scanned_registry(&dir);
            let (addr, handle) = serve_with_plugins_dir_and_registry(dir.clone(), registry).await;
            let got_resp = client
                .get(format!(
                    "http://{addr}/api/v1/admin/plugins/acme-store-withschema/schema"
                ))
                .header("authorization", "Bearer admintok")
                .send()
                .await
                .unwrap();
            let got_status = got_resp.status();
            let got: serde_json::Value = got_resp.json().await.unwrap();
            assert_eq!(got_status.as_u16(), 200, "schema get body: {got}");
            assert_eq!(got["name"], "acme-store-withschema");
            assert_eq!(got["schema"], schema);
            assert_eq!(got["schema_error"], serde_json::Value::Null);
            assert_eq!(got["source"], "manifest");

            assert_eq!(got["trust"]["verdict"], "unverified");

            let _ = std::fs::remove_dir_all(&dir);
            handle.abort();
        }
        "rescanned" => {
            // The same directory, rescanned once a plugin without a schema joined it.
            let dir = tmp_plugins_dir("schema");
            std::fs::write(dir.join(file), &tarball).unwrap();
            let no_schema_tarball = admin_test_tarball("acme-store-junk", "junkstore");
            std::fs::write(dir.join("acme-store-junk.tar.gz"), &no_schema_tarball).unwrap();
            let registry2 = scanned_registry(&dir);
            let (addr2, handle2) =
                serve_with_plugins_dir_and_registry(dir.clone(), registry2).await;
            let response = client
                .get(format!(
                    "http://{addr2}/api/v1/admin/plugins/acme-store-junk/schema"
                ))
                .header("authorization", "Bearer admintok")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            let got2: serde_json::Value = response.json().await.unwrap();
            assert_eq!(got2.get("schema"), Some(&serde_json::Value::Null));

            let got1_again: serde_json::Value = client
                .get(format!(
                    "http://{addr2}/api/v1/admin/plugins/acme-store-withschema/schema"
                ))
                .header("authorization", "Bearer admintok")
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(got1_again["schema"], schema);

            let _ = std::fs::remove_dir_all(&dir);
            handle2.abort();
        }
        _ => {
            let bad_lib = b"junk library bytes for acme-store-badschema (never dlopened)".to_vec();
            let mut bad_m = test_manifest("acme-store-badschema", "badschema", "acme", "1.0.0");
            bad_m.settings_schema = Some("{ not valid json".into());
            let bad_tarball = unsigned_tarball(bad_m, &bad_lib);
            let bad_dir = tmp_plugins_dir("badschema");
            std::fs::write(bad_dir.join("acme-store-badschema.tar.gz"), &bad_tarball).unwrap();
            let bad_registry = scanned_registry(&bad_dir);
            let (bad_addr, bad_handle) =
                serve_with_plugins_dir_and_registry(bad_dir.clone(), bad_registry).await;
            let got_bad: serde_json::Value = client
                .get(format!(
                    "http://{bad_addr}/api/v1/admin/plugins/acme-store-badschema/schema"
                ))
                .header("authorization", "Bearer admintok")
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(got_bad["schema"], serde_json::Value::Null);
            assert!(
                got_bad["schema_error"].as_str().is_some(),
                "corrupt settings_schema reports schema_error, not a bare null: {got_bad}"
            );

            let missing = client
                .get(format!(
                    "http://{bad_addr}/api/v1/admin/plugins/nope/schema"
                ))
                .header("authorization", "Bearer admintok")
                .send()
                .await
                .unwrap();
            assert_eq!(missing.status().as_u16(), 404);

            let _ = std::fs::remove_dir_all(&bad_dir);
            bad_handle.abort();
        }
    }
}

#[tokio::test]
async fn test_admin_v1_plugin_install_same_name_different_file_is_409() {
    if !isolated_card_case("test_admin_v1_plugin_install_same_name_different_file_is_409").await {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("h2");
    let (addr, handle) = serve_with_plugins_dir(dir.clone()).await;

    let v1 = admin_test_tarball_versioned("busbar-store-x", "storex", "1.0.0");
    let (s1, _) = install(addr, "busbar-store-x-1.0.0.tar.gz", &v1).await;
    assert_eq!(s1, 201, "first install succeeds");

    let v2 = admin_test_tarball_versioned("busbar-store-x", "storex", "1.1.0");
    let (s2, b) = install(addr, "busbar-store-x-1.1.0.tar.gz", &v2).await;
    assert_eq!(
        s2, 409,
        "same-name under a different filename must conflict, not brick the next boot"
    );
    assert_eq!(b["error"]["code"], "conflict");
    assert_eq!(
        reason(&b),
        "name_collision",
        "a same-name second file carries the declared reason: {b}"
    );
    assert!(
        !dir.join("busbar-store-x-1.1.0.tar.gz").exists(),
        "the conflicting second file must NOT be published"
    );

    let tars: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tar.gz"))
        .collect();
    assert_eq!(tars.len(), 1, "only the original v1.0.0 file remains");

    let _ = std::fs::remove_dir_all(&dir);
    handle.abort();
}

#[tokio::test]
async fn test_admin_v1_plugin_install_corrupt_existing_tarball_blocks_publish() {
    if !isolated_card_case("test_admin_v1_plugin_install_corrupt_existing_tarball_blocks_publish")
        .await
    {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("m7");

    std::fs::write(
        dir.join("busbar-store-corrupt.tar.gz"),
        b"not a real tarball",
    )
    .unwrap();
    let (addr, handle) = serve_with_plugins_dir(dir.clone()).await;

    let good = admin_test_tarball("busbar-store-good", "goodstore");
    let (status, _) = install(addr, "busbar-store-good.tar.gz", &good).await;
    assert_ne!(
        status, 201,
        "an unvalidatable installed set must NOT let a new install publish (fail-open closed)"
    );
    assert_eq!(status, 409, "surfaced as a conflict");
    assert!(
        !dir.join("busbar-store-good.tar.gz").exists(),
        "nothing published while the installed set is unvalidatable"
    );

    let _ = std::fs::remove_dir_all(&dir);
    handle.abort();
}

#[tokio::test]
async fn test_admin_v1_plugin_install_rejections() {
    let Some(phase) = isolated_card_phase(
        "test_admin_v1_plugin_install_rejections",
        &["unsigned-ok", "strict"],
    )
    .await
    else {
        return;
    };
    crate::dist_root_install::install();
    if phase == "unsigned-ok" {
        let dir = tmp_plugins_dir("rej");
        let (addr, handle) = serve_with_plugins_dir(dir.clone()).await;
        let client = reqwest::Client::new();

        let bad = client
            .post(format!("http://{addr}/api/v1/admin/plugins"))
            .header("authorization", "Bearer admintok")
            .json(&Upload::raw("x.tar.gz", "!!!not base64!!!"))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status().as_u16(), 400);
        let b: serde_json::Value = bad.json().await.unwrap();
        assert_eq!(b["error"]["code"], "invalid_request");

        let (status, _) = install(addr, "nope.tar.gz", b"not a tarball").await;
        assert_eq!(status, 400);
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "nothing published"
        );
        let _ = std::fs::remove_dir_all(&dir);
        handle.abort();
    } else {
        let strict_dir = tmp_plugins_dir("strict");
        let (strict_addr, strict_handle) =
            serve_admission(strict_dir.clone(), strict_posture(), None).await;
        let tarball = admin_test_tarball("acme-store-x", "acmex");
        let (status, b) = install(strict_addr, "x.tar.gz", &tarball).await;
        assert_eq!(
            status, 409,
            "the strict default posture rejects an unsigned upload over the API"
        );
        assert_eq!(b["error"]["code"], "conflict");
        assert_eq!(reason(&b), "untrusted_upload", "{b}");
        assert_eq!(
            std::fs::read_dir(&strict_dir).unwrap().count(),
            0,
            "nothing published on a trust rejection"
        );
        let _ = std::fs::remove_dir_all(&strict_dir);
        strict_handle.abort();
    }
}

#[test]
fn an_inspect_of_no_tarball_is_refused_as_an_invalid_plugin_tarball() {
    let Err(Refusal::Validation(why)) =
        ADMISSION.inspect(b"not a tarball at all", &strict_posture())
    else {
        panic!("a body that is no tarball is a validation refusal");
    };
    assert!(why.starts_with("invalid plugin tarball"), "{why}");
}

#[tokio::test]
async fn a_bootstrap_archive_upload_and_rollback_refuse_a_changed_base_pin_before_publication() {
    if !isolated_card_case(
        "a_bootstrap_archive_upload_and_rollback_refuse_a_changed_base_pin_before_publication",
    )
    .await
    {
        return;
    }
    crate::dist_root_install::install();
    let dir = tmp_plugins_dir("bootstrap-archive-mutation");
    let key = SigningKey::from_bytes(&[0x38; 32]);
    // The overlay bootstrap policy reads the image's compatibility stamp, so the archive carries
    // the actual stamped Store image; the changed archive differs in its manifest.
    let library = crate::root::test_plugins::application_store_library();
    let image = crate::root::test_plugins::native_image(&library);
    let bytes = std::fs::read(&library).expect("the actual Store artifact reads");
    let first_manifest = crate::root::test_plugins::native_manifest("store", &library, "acme");
    let mut changed_manifest = first_manifest.clone();
    changed_manifest.description = "changed archive".into();
    let first = crate::root::test_plugins::signed(&key, first_manifest, &bytes);
    let changed = crate::root::test_plugins::signed(&key, changed_manifest, &bytes);
    let file = "anchor.tar.gz";
    std::fs::write(dir.join(file), &first).unwrap();
    let config = dir.with_extension("config.yaml");
    let providers = dir.with_extension("providers.yaml");
    std::fs::write(&providers, "{}\n").unwrap();
    let write_base = |hash: &str| {
        let document = serde_json::json!({"providers":{},
            "providers_file": providers,
            "store":{"module":image.name,"settings":{"db_path":dir.join("application.sqlite")}},
            "plugins":{"enabled":true,"dir":dir,
                "trust":{"publishers":[{"name":"acme","plugins":[image.name],"keys":[{"public_key":hex::encode(key.verifying_key().to_bytes()),"revoked":false}]}]},
                "fetch":[{"url":"https://plugins.invalid/anchor.tar.gz","sha256":hash}]}});
        std::fs::write(
            &config,
            busbar_contract::yaml::to_string(&document).unwrap(),
        )
        .unwrap();
    };
    write_base(&crate::root::loader::sign::sha256_hex(&first));
    let mut posture = publisher_posture("acme", &key);
    posture.trust.publishers[0].plugins.push(image.name.clone());
    posture.enabled = true;
    posture.dir = dir.display().to_string();
    let (addr, handle) = serve_admission_with_inputs(
        dir.clone(),
        posture,
        None,
        Some((config.clone(), providers.clone())),
    )
    .await;
    let (status, body) = install(addr, file, &changed).await;
    // T24 R7 (139f341318): an install is judged in the plugins directory a restart scans once the
    // upload lands, so the fetch pre-scan reads the uploaded bytes against the base pin first
    // (the gate order D169 keeps): refused 400 with the pre-scan's own text, nothing published.
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "BUSBAR-8105", "{body}");
    let text = message(&body);
    assert!(
        text.contains("anchor.tar.gz") && text.contains("does not match the pin"),
        "{body}"
    );
    assert_eq!(std::fs::read(dir.join(file)).unwrap(), first);

    write_base(&crate::root::loader::sign::sha256_hex(&changed));
    let config_before = std::fs::read(&config).unwrap();
    let catalog_before = store_catalog(addr).await;
    let response = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/admin/plugins/rollback"))
        .header("authorization", "Bearer admintok")
        .json(&serde_json::json!({"file":file}))
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body: serde_json::Value = response.json().await.unwrap();
    // LAND-OK: EXPECTED a_bootstrap_archive_upload_and_rollback_refuse_a_changed_base_pin_before_publication pm/notes/T16.md D169: the fetch pre-scan judges the on-disk archive against the changed pin first, so rollback is refused 400 with its own text (still refused, nothing published).
    assert_eq!(status.as_u16(), 400, "{body}");
    assert_eq!(body["code"], "BUSBAR-8105", "{body}");
    let text = message(&body);
    assert!(
        text.contains("anchor.tar.gz") && text.contains("does not match the pin"),
        "{body}"
    );
    assert_eq!(std::fs::read(dir.join(file)).unwrap(), first);
    assert_eq!(std::fs::read(&config).unwrap(), config_before);
    assert_eq!(store_catalog(addr).await, catalog_before);
    handle.abort();
    std::fs::remove_file(config).unwrap();
    std::fs::remove_file(providers).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn admission_retains_the_actual_rotated_signer_and_never_claims_unknown_signature_text() {
    let dir = tmp_plugins_dir("admission-actual-signer");
    let old_key = SigningKey::from_bytes(&[71; 32]);
    let active_key = SigningKey::from_bytes(&[72; 32]);
    let mut cfg = publisher_posture("acme", &old_key);
    cfg.trust.publishers[0]
        .keys
        .push(busbar_kernel::config::PluginPublisherKey {
            public_key: hex::encode(active_key.verifying_key().to_bytes()),
            revoked: false,
        });
    let bytes = signed_tarball(
        &active_key,
        test_manifest("acme-store-s", "s", "acme", "1.0.0"),
        b"actual signer",
    );
    let expected = crate::root::loader::release_trust::wire::key_id(
        &crate::root::loader::sign::ReleaseKey::Ed25519(active_key.verifying_key()),
    );
    let admitted = ADMISSION
        .admit_upload(&dir, "s.tar.gz", &bytes, &cfg)
        .expect("second active key admits");
    assert_eq!(
        admitted.verification.signers,
        std::slice::from_ref(&expected)
    );
    assert_eq!(admitted.verification.root, None);
    assert_eq!(admitted.verification.keys_version, None);
    let (_, judged, proof) = ADMISSION
        .inspect_with_verification(&bytes, &cfg)
        .expect("same prospective proof");
    assert!(matches!(judged, Judged::Trusted { .. }));
    assert_eq!(proof, admitted.verification);
    cfg.trust.publishers.clear();
    cfg.trust.allow_untrusted = true;
    let (_, judged, proof) = ADMISSION
        .inspect_with_verification(&bytes, &cfg)
        .expect("unknown signature opt-in");
    assert_eq!(judged, Judged::Allowed);
    assert_eq!(proof, busbar_contract::plugin_rows::Verification::default());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
}
