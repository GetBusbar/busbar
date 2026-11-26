// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
// shared by several test binaries; each uses a subset
#![allow(dead_code, unused_imports)]

use busbar_plugin_loader::{
    list_plugin_files, plugin_library_filename, scan_and_validate,
    sign::{sha256_hex, sign, Manifest, SigningKey, TrustPolicy},
    supported_abi, tarball, PluginRegistry,
};
use std::path::{Path, PathBuf};

#[path = "native_store_startup.rs"]
mod native_fixture;
pub(crate) use native_fixture::{core_over, started};

/// Build a canonical fixture reference from the admitted source owner's grammar.
pub fn source_reference(
    axis: &dyn busbar_contract::secret::SecretAxis,
    role: &str,
    value: impl Into<String>,
) -> busbar_contract::secret_ref::SecretRef {
    axis.sugars()
        .reference_for_role(role, value)
        .expect("the admitted source declares the fixture's role")
}

/// The separately built durable Store used by normal application boot fixtures.
pub fn application_store_library() -> PathBuf {
    busbar_plugin_loader::test_host::needs_dropped_in_plugins("BUSBAR_TEST_SQLITE_CDYLIB");
    let path = PathBuf::from(
        std::env::var_os("BUSBAR_TEST_SQLITE_CDYLIB")
            .expect("BUSBAR_TEST_SQLITE_CDYLIB names the actual application Store image"),
    );
    assert!(
        path.is_absolute() && path.is_file(),
        "the actual application Store image exists"
    );
    path
}

/// A separately built MIN-3 image a child-boot fixture stages: its `kind`, the busbar-ci-checks test-libs
/// variable that names its file, and the archive stem it is staged under in the plugins directory.
#[derive(Clone, Copy)]
pub struct TestImage {
    pub kind: &'static str,
    pub variable: &'static str,
    pub archive: &'static str,
}

/// The application Store (the sqlite row); staged as `store.tar.gz`, the name inventory tests read.
pub const STORE_IMAGE: TestImage = TestImage {
    kind: "store",
    variable: "BUSBAR_TEST_SQLITE_CDYLIB",
    archive: "store",
};

/// The token-verifying OIDC identity provider (the oidc row).
pub const OIDC_IMAGE: TestImage = TestImage {
    kind: "auth",
    variable: "BUSBAR_TEST_AUTH_OIDC_CDYLIB",
    archive: "oidc",
};

/// The OAuth auth-chain module (the oauth row).
pub const OAUTH_IMAGE: TestImage = TestImage {
    kind: "auth",
    variable: "BUSBAR_TEST_AUTH_OAUTH_CDYLIB",
    archive: "oauth",
};

/// The Prometheus exporter (the export-prometheus row).
pub const PROMETHEUS_IMAGE: TestImage = TestImage {
    kind: "export",
    variable: "BUSBAR_TEST_EXPORT_PROMETHEUS_CDYLIB",
    archive: "export-prometheus",
};

/// The request-log webhook exporter (the export-webhook row).
pub const WEBHOOK_IMAGE: TestImage = TestImage {
    kind: "export",
    variable: "BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB",
    archive: "export-webhook",
};

/// The neutral reference pull export (`ref_export_pull_image`, `BUSBAR_TEST_REF_EXPORT_PULL_CDYLIB`): a metrics sink
/// that declares scopes, the host recorder and the one-instance rule. Core's pull-path tests use it, never a product sink.
pub const REF_EXPORT_PULL_IMAGE: TestImage = TestImage {
    kind: "export",
    variable: "BUSBAR_TEST_REF_EXPORT_PULL_CDYLIB",
    archive: "ref-export-pull",
};

/// The neutral reference export (`ref_export_image`, `BUSBAR_TEST_REF_EXPORT_CDYLIB`): a logs sink, optionally POSTing
/// each line to a `url` setting.
pub const REF_EXPORT_IMAGE: TestImage = TestImage {
    kind: "export",
    variable: "BUSBAR_TEST_REF_EXPORT_CDYLIB",
    archive: "ref-export",
};

/// Stage every image in `images` into `directory`, each signed as [`FIXTURE_PUBLISHER`] with the key
/// [`trusted_config`] trusts, its manifest completed from its stamp and header. Returns each image's
/// stamped module name, in order. An unset or missing image fails naming its variable: never a skip.
pub fn stage(directory: &Path, images: &[TestImage]) -> Vec<String> {
    stage_signed(directory, images, FIXTURE_PUBLISHER, &key(0x5a))
}

/// [`stage`] as the release's own images (the first-party publisher, sealed under the release key the
/// test builds trust, the same key as the fixture publisher's), so each
/// is admitted first-party as a shipped image is: only a first-party export image is granted the host
/// recorder `/metrics` renders (#65).
pub fn stage_release(directory: &Path, images: &[TestImage]) -> Vec<String> {
    stage_signed(
        directory,
        images,
        busbar_plugin_loader::sign::FIRST_PARTY_PUBLISHER,
        &key(0x5a),
    )
}

fn stage_signed(
    directory: &Path,
    images: &[TestImage],
    publisher: &str,
    signing_key: &SigningKey,
) -> Vec<String> {
    images
        .iter()
        .map(|image| {
            busbar_plugin_loader::test_host::needs_dropped_in_plugins(image.variable);
            let path = PathBuf::from(std::env::var_os(image.variable).unwrap_or_else(|| {
                panic!(
                    "{} is unset: it names the {} image the fixture stages (busbar-ci-checks test-libs); this test never skips",
                    image.variable, image.kind
                )
            }));
            assert!(
                path.is_absolute() && path.is_file(),
                "{} must name an existing image file, got {}",
                image.variable,
                path.display()
            );
            let manifest = native_manifest(image.kind, &path, publisher);
            let module = manifest.name.clone();
            let bytes = std::fs::read(&path)
                .unwrap_or_else(|e| panic!("{} image reads: {e}", image.variable));
            std::fs::write(
                directory.join(format!("{}.tar.gz", image.archive)),
                signed(signing_key, manifest, &bytes),
            )
            .unwrap_or_else(|e| panic!("stage the {} image: {e}", image.variable));
            module
        })
        .collect()
}

pub fn application_store_settings(directory: &Path) -> busbar_contract::json::Value {
    busbar_contract::json::json!({ "db_path": directory.join("application.sqlite") })
}

/// The explicit configuration document for the same fixture plugin policy used at boot.
pub fn config_document(config: &busbar_kernel::config::PluginsCfg) -> busbar_contract::json::Value {
    let publishers: Vec<_> = config
        .trust
        .publishers
        .iter()
        .map(|p| {
            busbar_contract::json::json!({
                "name": p.name, "plugins": p.plugins, "keys": p.keys.iter().map(|key| busbar_contract::json::json!({"public_key": key.public_key, "revoked": key.revoked})).collect::<Vec<_>>()
            })
        })
        .collect();
    let fetch: Vec<_> = config
        .fetch
        .iter()
        .map(|entry| match entry {
            busbar_kernel::config::PluginFetch::Url(value) => {
                busbar_contract::json::json!({"url": value.url, "sha256": value.sha256})
            }
            busbar_kernel::config::PluginFetch::Release(value) => {
                busbar_contract::json::json!({"release": value.release, "sha256": value.sha256})
            }
            busbar_kernel::config::PluginFetch::Env(value) => {
                busbar_contract::json::json!({"env": value.env})
            }
        })
        .collect();
    busbar_contract::json::json!({
        "enabled": config.enabled, "dir": config.dir, "min_versions": config.min_versions,
        "trust": {"publishers": publishers, "allow_untrusted": config.trust.allow_untrusted}, "fetch": fetch
    })
}

pub fn trusted_config_document(directory: &Path) -> busbar_contract::json::Value {
    config_document(&trusted_config(directory))
}

/// Publisher explicitly configured by normal distribution fixtures.
pub const FIXTURE_PUBLISHER: &str = "distribution-fixture";

/// Trust the exact staged fixture archives through ordinary configured-publisher admission.
pub fn trusted_config(directory: &Path) -> busbar_kernel::config::PluginsCfg {
    trusted_config_with_key(directory, &key(0x5a))
}

/// [`trusted_config`] whose publisher also signs the exact canonical `candidates` a test installs
/// later through the admin API (a configured publisher signs only the names its `plugins` lists).
pub fn trusted_config_admitting(
    directory: &Path,
    candidates: &[&str],
) -> busbar_kernel::config::PluginsCfg {
    trusted_config_naming(directory, &key(0x5a), candidates)
}

pub(crate) fn trusted_config_with_key(
    directory: &Path,
    signing_key: &SigningKey,
) -> busbar_kernel::config::PluginsCfg {
    trusted_config_naming(directory, signing_key, &[])
}

/// The staged archives' canonical names and `candidates`, each named once: several archives may
/// carry one image, and the trust policy refuses a publisher that names a plugin twice.
fn trusted_config_naming(
    directory: &Path,
    signing_key: &SigningKey,
    candidates: &[&str],
) -> busbar_kernel::config::PluginsCfg {
    let mut archives: Vec<_> = std::fs::read_dir(directory)
        .expect("the fixture plugin directory exists")
        .map(|entry| entry.expect("the fixture directory entry reads").path())
        .filter(|path| path.is_file() && path.to_string_lossy().ends_with(".tar.gz"))
        .collect();
    archives.sort();
    let fetch: Vec<serde_json::Value> = archives
        .iter()
        .map(|path| {
            let name = path
                .file_name()
                .unwrap()
                .to_str()
                .expect("fixture archive name is UTF-8");
            serde_json::json!({
                "url": format!("https://distribution-fixtures.example/{name}"),
                "sha256": sha256(&std::fs::read(path).expect("the exact fixture archive reads"))
            })
        })
        .collect();
    let names: std::collections::BTreeSet<String> = archives
        .iter()
        .map(|path| {
            tarball::unpack(&std::fs::read(path).expect("fixture archive reads"))
                .expect("fixture archive unpacks")
                .manifest
                .name
        })
        .chain(candidates.iter().map(|name| (*name).to_owned()))
        .collect();
    let mut config = busbar_kernel::config::PluginsCfg {
        enabled: true,
        dir: directory.to_string_lossy().into_owned(),
        fetch: serde_json::from_value(serde_json::Value::Array(fetch))
            .expect("fixture archive pins"),
        ..Default::default()
    };
    config
        .trust
        .publishers
        .push(busbar_kernel::config::PluginPublisher {
            name: FIXTURE_PUBLISHER.into(),
            plugins: names.into_iter().collect(),
            keys: vec![busbar_kernel::config::PluginPublisherKey {
                public_key: hex::encode(signing_key.verifying_key().as_bytes()),
                revoked: false,
            }],
        });
    config
}

/// A native MIN-3 image's stamped identity and its header's ordered `former_names`.
pub struct NativeImage {
    pub name: String,
    pub version: String,
    pub former: Vec<String>,
}

/// The identity of the native image at `path` (the application Store is a MIN-3 image: its stamp,
/// not a door Statement, names it).
pub fn native_image(path: &Path) -> NativeImage {
    let bytes =
        busbar_plugin_loader::pack_native::read_image(path).expect("the native image reads");
    let (name, version, former) = match busbar_plugin_loader::pack_native::identity(&bytes) {
        Ok(identity) => identity,
        Err(e) => panic!(
            "the image is a native MIN-3 image: {e:?}\n{}",
            stamp_magic_sites(path, &bytes)
        ),
    };
    NativeImage {
        name,
        version,
        former,
    }
}

/// Where each copy of the stamp magic lies in an image the stamp scan refused: its file offset, the
/// ELF section that holds it, and the 32 bytes before it, so a refused test image names its second copy.
fn stamp_magic_sites(path: &Path, bytes: &[u8]) -> String {
    let magic = busbar_plugin_abi::stamp::STAMP_MAGIC;
    let sections = elf_sections(bytes);
    let mut out = format!("{} ({} bytes):", path.display(), bytes.len());
    for (at, _) in bytes
        .windows(magic.len())
        .enumerate()
        .filter(|(_, w)| *w == magic)
    {
        let section = sections
            .iter()
            .find(|(_, off, size)| (*off..off.saturating_add(*size)).contains(&(at as u64)))
            .map_or("<no section>", |(name, _, _)| name.as_str());
        let before = &bytes[at.saturating_sub(32)..at];
        out.push_str(&format!(
            "\n  magic at {at:#x} in {section}; before: {}",
            hex::encode(before)
        ));
    }
    out
}

/// An ELF64 little-endian image's section headers as (name, file offset, size); empty for any other image.
fn elf_sections(bytes: &[u8]) -> Vec<(String, u64, u64)> {
    let u16_at = |at: usize| {
        bytes
            .get(at..at + 2)
            .map(|b| u64::from(u16::from_le_bytes([b[0], b[1]])))
    };
    let u32_at = |at: usize| {
        bytes
            .get(at..at + 4)
            .map(|b| u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
    };
    let u64_at = |at: usize| {
        bytes.get(at..at + 8).map(|b| {
            let mut one = [0u8; 8];
            one.copy_from_slice(b);
            u64::from_le_bytes(one)
        })
    };
    if !bytes.starts_with(b"\x7fELF\x02\x01") {
        return Vec::new();
    }
    let (Some(shoff), Some(shentsize), Some(shnum), Some(shstrndx)) =
        (u64_at(0x28), u16_at(0x3a), u16_at(0x3c), u16_at(0x3e))
    else {
        return Vec::new();
    };
    let header = |i: u64| (shoff + i * shentsize) as usize;
    let Some(strtab) = u64_at(header(shstrndx) + 24) else {
        return Vec::new();
    };
    (0..shnum)
        .filter_map(|i| {
            let h = header(i);
            let name_at = (strtab + u32_at(h)?) as usize;
            let name = bytes.get(name_at..)?;
            let end = name.iter().position(|&b| b == 0)?;
            let name = String::from_utf8_lossy(&name[..end]).into_owned();
            Some((name, u64_at(h + 24)?, u64_at(h + 32)?))
        })
        .collect()
}

/// A `kind` manifest for the native image at `path`, completed from its stamp and header as
/// `busbar pack` completes it: its alias is the header's first former name.
pub fn native_manifest(kind: &str, path: &Path, publisher: &str) -> Manifest {
    let bytes =
        busbar_plugin_loader::pack_native::read_image(path).expect("the native image reads");
    let image = native_image(path);
    let mut m = manifest(kind, &image.name, publisher);
    m.version = image.version;
    m.alias = image
        .former
        .first()
        .cloned()
        .expect("a native image states its alias among its former_names");
    busbar_plugin_loader::pack_native::complete(&bytes, m, None)
        .expect("the native manifest completes from its stamp and header")
}

/// A `kind` manifest for a native image whose describe `busbar pack` refuses (the schema bomb): since T107-S2
/// pack describes the image and signs its Statement rendering, so such an image reaches the host only as a
/// signer packing by other means delivers it. The manifest carries the stamp's and header's identity and no
/// statement; the assertion keeps the premise that pack itself refuses the image.
pub fn native_manifest_pack_refuses(kind: &str, path: &Path, publisher: &str) -> Manifest {
    let bytes =
        busbar_plugin_loader::pack_native::read_image(path).expect("the native image reads");
    let image = native_image(path);
    let mut m = manifest(kind, &image.name, publisher);
    m.version = image.version;
    m.alias = image
        .former
        .first()
        .cloned()
        .expect("a native image states its alias among its former_names");
    let refused = busbar_plugin_loader::pack_native::complete(&bytes, m.clone(), None);
    assert!(
        refused.is_err(),
        "pack refuses this image's describe: {refused:?}"
    );
    m.former_names = image.former;
    m.sha256 = sha256_hex(&bytes);
    m
}

pub fn manifest(kind: &str, name: &str, publisher: &str) -> Manifest {
    Manifest {
        name: name.into(),
        alias: name.into(),
        kind: kind.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        publisher: publisher.into(),
        abi_version: supported_abi(kind).unwrap_or(0),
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

pub fn pack(kind: &str, name: &str, lib: &[u8], publisher: &str) -> Vec<u8> {
    seal(manifest(kind, name, publisher), lib)
}

pub fn seal(mut m: Manifest, lib: &[u8]) -> Vec<u8> {
    m.sha256 = sha256(lib);
    package(&m, lib)
}

/// `m` packed with `lib` and signed by `key` as its publisher's verifier admits it: a first-party
/// manifest carries a real release seal rooted at `key` (the verifier refuses a first-party
/// artifact with a bare manifest signature), a configured publisher's carries its manifest
/// signature.
pub fn signed(key: &SigningKey, m: Manifest, lib: &[u8]) -> Vec<u8> {
    if m.publisher == busbar_plugin_loader::sign::FIRST_PARTY_PUBLISHER {
        package(
            &busbar_plugin_loader::sign::seal_test_artifact(key, m, lib),
            lib,
        )
    } else {
        package(&sign(key, m, lib), lib)
    }
}

pub fn package(m: &Manifest, lib: &[u8]) -> Vec<u8> {
    tarball::package(m, "lib.so", lib).expect("the plugin packs")
}

pub fn sha256(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn release_policy(release: &SigningKey) -> TrustPolicy {
    TrustPolicy {
        first_party_key: Some(release.verifying_key()),
        binary_version: env!("CARGO_PKG_VERSION").into(),
        ..Default::default()
    }
}

/// Stage the separately built image `variable` names (`busbar-ci-checks test-libs`) under `directory` as
/// a fixture-signed `kind` archive, as an operator drops it in; its stamp names the module. Unset
/// is a failure naming the variable, never a skip.
pub(crate) fn stage_dropped_in(directory: &Path, kind: &str, variable: &str) -> String {
    busbar_plugin_loader::test_host::needs_dropped_in_plugins(variable);
    let path = PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| {
        panic!("{variable} is unset: it names the image under test (busbar-ci-checks test-libs); this test never skips")
    }));
    assert!(
        path.is_absolute() && path.is_file(),
        "{variable} must name an existing image file, got {}",
        path.display()
    );
    let manifest = native_manifest(kind, &path, FIXTURE_PUBLISHER);
    let module = manifest.name.clone();
    let bytes = std::fs::read(&path).expect("read the separately built image");
    let archive = signed(&key(0x5a), manifest, &bytes);
    std::fs::write(directory.join(format!("{module}.tar.gz")), archive)
        .expect("stage the signed archive");
    module
}

pub fn scratch(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "busbar-plugins-{tag}-{}-{next}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a scratch directory");
    dir
}

pub(crate) fn boot_with(dir: &Path, policy: &TrustPolicy) -> PluginRegistry {
    scan_and_validate(dir, policy).expect("the plugins directory scans")
}

fn profile_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.parent()?.to_path_buf())
}

pub(crate) fn cdylib_path(snake: &str) -> Option<PathBuf> {
    let profile = profile_dir()?;
    let exact = plugin_library_filename(snake);
    let (stem, ext) = exact.rsplit_once('.')?;
    let (stem, ext) = (format!("{stem}-"), format!(".{ext}"));
    let is_lib = |p: &PathBuf| {
        let f = p.file_name().and_then(|f| f.to_str()).unwrap_or("");
        f == exact
            || f.strip_prefix(stem.as_str())
                .and_then(|rest| rest.strip_suffix(ext.as_str()))
                .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    [profile.clone(), profile.join("deps")]
        .iter()
        .flat_map(|d| std::fs::read_dir(d).into_iter().flatten().flatten())
        .map(|e| e.path())
        .filter(is_lib)
        .filter_map(|p| Some((std::fs::metadata(&p).ok()?.modified().ok()?, p)))
        .max()
        .map(|(_, p)| p)
}

pub fn missing(name: &str, command: &str) -> ! {
    panic!("the {name} cdylib is not built: run `{command}` first (this test never skips)")
}

pub const BUILD_PINNED: &str = "cargo test -p busbar --no-run";

pub const BUILD_LOADER_EXAMPLES: &str = "cargo build -p busbar-plugin-loader --examples";

pub const BUILD_BUSBAR_EXAMPLES: &str = "cargo build -p busbar --examples";

#[cfg(test)]
include!(concat!(env!("OUT_DIR"), "/common_test_sources.rs"));

fn libraries() -> Vec<PathBuf> {
    let Some(profile) = profile_dir() else {
        return Vec::new();
    };
    let dirs = [
        profile.clone(),
        profile.join("deps"),
        profile.join("examples"),
    ];
    let mut found: Vec<(std::time::SystemTime, PathBuf)> = dirs
        .iter()
        .flat_map(|dir| list_plugin_files(dir).into_iter().map(move |f| dir.join(f)))
        .filter_map(|p| Some((std::fs::metadata(&p).ok()?.modified().ok()?, p)))
        .collect();
    found.sort_by_key(|(mtime, _)| std::cmp::Reverse(*mtime));
    found.into_iter().map(|(_, p)| p).collect()
}

/// The loader's `native_schema_bomb` example: a MIN-3 store whose describe answers a recursion-bomb D_SCHEMA.
pub fn native_schema_bomb_path() -> Option<PathBuf> {
    busbar_plugin_loader::test_host::needs_dropped_in_plugins(
        "the loader's native_schema_bomb example",
    );
    let file = plugin_library_filename("native_schema_bomb");
    libraries()
        .into_iter()
        .find(|p| p.file_name().is_some_and(|n| n == file.as_str()))
}

/// The operator admin token an admin test presents, as `Authorization: Bearer`. 1.6 has no open
/// admin posture (`admin_auth: []` is refused at boot, ADMIN-API-1.6-ONE-MODEL §8.1.1), so an
/// admin test configures the operator credential and sends this token.
pub const OPERATOR_TOKEN: &str = "admintok";

/// The operator's 1.6 settings digest, `identity-providers.<operator>.settings.sha256`: the
/// SHA-256 of [`OPERATOR_TOKEN`] as 64 lower-case hex characters.
pub fn operator_sha256() -> String {
    sha256(OPERATOR_TOKEN.as_bytes())
}

/// An HTTP client that presents [`OPERATOR_TOKEN`] as `Authorization: Bearer` on every request
/// (a request that sets its own `authorization` keeps it).
pub fn operator_client() -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        reqwest::header::HeaderValue::from_static("Bearer admintok"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .expect("the operator client builds")
}

/// A fixture deployment as the root listeners need it since #359 SEC-L1 (2f61a291e9): a listener with no TLS
/// boots only with its explicit plaintext acceptance, which the owner ruling has fixtures write ("kernel and root
/// make_root_cfg fixtures write the explicit plaintext acceptance for both root listeners"). A listener with TLS,
/// or one whose acceptance the document already wrote, is left as it is.
pub(crate) fn plaintext_listeners(
    mut cfg: busbar_kernel::config::RootCfg,
) -> busbar_kernel::config::RootCfg {
    use busbar_plugin_abi::host_side::caller::Accept;
    let plain = || busbar_kernel::config::min3::InsecureTransport {
        accept: Accept(Accept::PLAINTEXT),
        reason: "test fixture listener".into(),
    };
    if cfg.tls.is_none() && cfg.listener_acceptances.listen.is_none() {
        cfg.listener_acceptances.listen = Some(plain());
    }
    if cfg.admin_tls.is_none() && cfg.listener_acceptances.admin_listen.is_none() {
        cfg.listener_acceptances.admin_listen = Some(plain());
    }
    cfg
}

/// The operator's 1.6 settings digest for a token a fixture wrote to `path`: 1.6 takes the operator
/// credential as `identity-providers.<operator>.settings.sha256`, and refuses the 1.5 `token:` form with its
/// remedy (c1b9b9e234, OPERATOR-FROM-ADMITTED-AUTH r3.1). The SHA-256 of the file's bytes, 64 lower-case hex.
pub fn operator_sha256_of(path: impl AsRef<std::path::Path>) -> String {
    sha256(&std::fs::read(path).expect("the fixture's operator token file reads"))
}

/// The neutral reference `kind: auth` fixture image (`ref_auth_image`, the `ref_auth` row of `busbar-ci-checks test-libs`),
/// named by `BUSBAR_TEST_REF_AUTH_CDYLIB`. Core tests that need "some real plugin module" use this, never a vendor product.
#[cfg(test)]
pub fn ref_auth_cdylib_path() -> Option<PathBuf> {
    busbar_plugin_loader::test_host::needs_dropped_in_plugins("BUSBAR_TEST_REF_AUTH_CDYLIB");
    std::env::var_os("BUSBAR_TEST_REF_AUTH_CDYLIB").map(PathBuf::from)
}

/// The neutral durable fixture Store (`fixture_store_image`, the `fixture-stores` row of `busbar-ci-checks test-libs`),
/// named by `BUSBAR_TEST_FIXTURE_STORE_CDYLIB`: a file-backed `kind: store` image that keeps what core commits across a
/// reopen and a process restart. Core tests that prove core's durability, admin or boot behaviour over *some* real
/// Store use this, never a vendor product. Unset is a failure naming the variable, never a skip.
pub fn fixture_store_library() -> PathBuf {
    fixture_store_image("BUSBAR_TEST_FIXTURE_STORE_CDYLIB")
}

/// The fixture Store body under its second, distinct identity (`fixture_store_second_image`), named by
/// `BUSBAR_TEST_FIXTURE_STORE_SECOND_CDYLIB`: the store plugin other than the configured one that an upload or a
/// rollback test stages.
pub fn fixture_store_second_library() -> PathBuf {
    fixture_store_image("BUSBAR_TEST_FIXTURE_STORE_SECOND_CDYLIB")
}

fn fixture_store_image(variable: &str) -> PathBuf {
    busbar_plugin_loader::test_host::needs_dropped_in_plugins(variable);
    let path = PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| {
        panic!("{variable} is unset: it names the fixture Store image (busbar-ci-checks test-libs); this test never skips")
    }));
    assert!(
        path.is_absolute() && path.is_file(),
        "{variable} must name an existing image file, got {}",
        path.display()
    );
    path
}

/// The fixture Store's settings over `directory`: its dataset is the one file `application.store` there.
pub fn fixture_store_settings(directory: &Path) -> busbar_contract::json::Value {
    busbar_contract::json::json!({ "path": directory.join("application.store") })
}

#[cfg(test)]
pub use token_verifier::*;

/// `token_verifier` is the cdylib lookup alone: the token-verifying `kind: auth` image is the OIDC product's
/// separately built MIN-3 cdylib, named by `BUSBAR_TEST_AUTH_OIDC_CDYLIB` (the `oidc` row of
/// `busbar-ci-checks test-libs`). busbar-auth-oidc publishes no root test sources since its MIN-3 port (c882ae1), so
/// the root crate and the default distribution look it up the same way. Unset is `None`: the test fails, never skips.
#[cfg(test)]
pub(crate) mod token_verifier {
    pub fn token_verifier_cdylib_path() -> Option<std::path::PathBuf> {
        busbar_plugin_loader::test_host::needs_dropped_in_plugins("BUSBAR_TEST_AUTH_OIDC_CDYLIB");
        std::env::var_os("BUSBAR_TEST_AUTH_OIDC_CDYLIB").map(std::path::PathBuf::from)
    }
}
