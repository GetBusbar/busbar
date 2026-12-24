// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `test-libs` and `with-test-libs <command>...`: the plugin images the root and dist/default tests
//! load by variable (owner rule CI-YAML-ONLY: this replaces `scripts/test-libs.sh`; PM TEST-LIBS-TO-RUST).
//!
//! `test-libs` builds every image once, in the debug profile, and writes `target/test-libs/env`, one
//! `VARIABLE=tree-relative path` line each. A miss is a finding (the CI job fails), never a skipped test.
//!
//! OWNER R5 (#14, #18): engine-green is the engine solo. An engine dev, MR or train pipeline builds the in-tree
//! rows only (the kind fixtures: one minimal image per plugin kind's ABI, from this tree). The product rows and the
//! native-listener fixture are the BUNDLE's ([`provisions_bundle`]): only the crate busbar's own tests (its bin is
//! `test = false` in this workspace; dist/default compiles them) and dist/default's tests read them, and both run
//! only in the release candidate (`.bundle-tests`, an rc or final tag), on the assembled bundle.
//!
//! - The product rows are each product's own plugin crate at its pin in `scripts/ci-product-pins.json`:
//!   the lock is checked against the pin, the source's `.busbar-ref` against the cohort SDK, and the
//!   crate is built `--features dropped-in` with every busbar crate its lock reaches patched to THIS
//!   tree's crate of the same name (both source URLs a plugin may name busbar by), so the image carries
//!   the engine contract under test. A source that no longer compiles against this tree is a finding
//!   (the plugin needs its repin), never a stale image staged.
//! - The in-tree rows are `busbar-plugin-test` examples and `busbar-plugin-loader`'s examples.
//! - The native-listener fixture: the sqlite image packed and signed with the fixture key, and the
//!   configuration that trusts exactly it.
//!
//! `with-test-libs` reads that file, resolves each path against the current directory and runs the
//! command with the variables set; its exit status is the command's (nextest's 100 stays 100).
//!
//! Reads `TEST_LIBS_GIT` (where the product repositories are; default `$CI_SERVER_URL/GetBusbar`).
//! Writes `ci-reports/house/test-libs.sha256` and `ci-reports/house/source.jsonl` (test fixtures, not
//! shipping evidence).

use std::path::{Path, PathBuf};
use std::process::Command;

use busbar_contract::json;

use crate::Outcome;

/// The pre-SDKCRATE engine (old pt2a) whose contract the A1 proof diffs against (SDK-CRATE-DESIGN §4).
const CANONICAL_BEFORE: &str = "552ef8c489";

/// SDK-CRATE-DESIGN §4 evidence, kept before any test lib is built (a test lib refused for an unfilled pin
/// must not hide it): this tree's canonical contract text (`abi-canon`), every section file and its
/// fingerprint, the text as of [`CANONICAL_BEFORE`] and the diff between them, in `ci-reports/abi-canon/` (the
/// test job's artifact). Only in CI (`CI_PROJECT_DIR`); it never fails the check, it reports why it wrote
/// nothing instead.
fn keep_canonical_text(root: &Path) {
    let Ok(project) = std::env::var("CI_PROJECT_DIR") else {
        return;
    };
    let dir = Path::new(&project).join("ci-reports/abi-canon");
    if let Err(error) = write_canonical_text(root, &dir) {
        eprintln!("test-libs: abi-canon evidence not written: {error}");
    }
}

fn write_canonical_text(root: &Path, dir: &Path) -> Result<(), String> {
    let write = |name: &str, text: &str| {
        std::fs::write(dir.join(name), text).map_err(|error| format!("{name}: {error}"))
    };
    std::fs::create_dir_all(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    let now = busbar_abi_canon::from_dir(root)?;
    for section in &now {
        write(&format!("{}.h", section.name), &section.text)?;
    }
    let text = busbar_abi_canon::joined(&now);
    write("canonical.txt", &text)?;
    let table: String = now
        .iter()
        .map(|s| format!("{} 0x{:016x}\n", s.name, busbar_abi_canon::fp(&s.text)))
        .collect();
    write("fingerprints.txt", &table)?;
    eprint!("test-libs: abi-canon fingerprints of this tree:\n{table}");
    match busbar_abi_canon::from_rev(root, CANONICAL_BEFORE) {
        Ok(before) => {
            let before = busbar_abi_canon::joined(&before);
            write("canonical-before.txt", &before)?;
            write("diff.txt", &busbar_abi_canon::diff::diff(&before, &text))?;
        }
        Err(error) => write("canonical-before.error.txt", &error)?,
    }
    Ok(())
}

pub(crate) const PINS: &str = "scripts/ci-product-pins.json";
const OUT: &str = "target/test-libs";
pub(crate) const ENV: &str = "target/test-libs/env";
/// A14 hermetic: the committed patched locks, one per product row: `<repo>.Cargo.lock` is the row's pinned lock
/// with every busbar crate patched to this tree (the lock cargo wrote), `<repo>.base` the pinned lock's sha256 it
/// was derived from. A lock whose base is the pin's and that `cargo metadata --locked` accepts is built from
/// with `--locked`: nothing resolves against the live index. Otherwise (a repin, an engine dependency change)
/// the row resolves live as before and the lock cargo wrote is left in [`STALE_LOCKS`] to commit; with
/// `TEST_LIBS_LOCKS=strict` that is a finding instead.
pub(crate) const LOCKS: &str = "ci/test-libs";
pub(crate) const STALE_LOCKS: &str = "ci-reports/test-libs-locks";

/// The committed patched lock of `repo` and its base file.
pub(crate) fn committed_lock(root: &Path, repo: &str) -> (PathBuf, PathBuf) {
    let dir = root.join(LOCKS);
    (
        dir.join(format!("{repo}.Cargo.lock")),
        dir.join(format!("{repo}.base")),
    )
}

/// Whether a committed lock was derived from the pinned lock `pin_lock_sha256` (its base file's text).
pub(crate) fn lock_base_matches(base: &str, pin_lock_sha256: &str) -> bool {
    !pin_lock_sha256.is_empty() && base.trim() == pin_lock_sha256
}

/// `TEST_LIBS_LOCKS=strict`: a stale or missing committed lock is a finding, not a live resolution.
fn strict_locks() -> bool {
    std::env::var("TEST_LIBS_LOCKS").is_ok_and(|mode| mode == "strict")
}
pub(crate) const FIXTURE_PUBLISHER: &str = "distribution-fixture";
pub(crate) const NATIVE_LISTENER_VARIABLE: &str = "BUSBAR_NATIVE_LISTENER_FIXTURE";
/// The fixture signing seed (test key; not shipping evidence).
const FIXTURE_SEED: [u8; 32] = [0x5a; 32];
const BUSBAR_URLS: [&str; 2] = [
    "https://github.com/GetBusbar/busbar",
    "https://github.com/GetBusbar/busbar.git",
];

/// A product plugin row: the variable the tests read and the product repository.
pub(crate) struct Product {
    pub(crate) name: &'static str,
    pub(crate) variable: &'static str,
    pub(crate) repo: &'static str,
}

const fn product(name: &'static str, variable: &'static str, repo: &'static str) -> Product {
    Product {
        name,
        variable,
        repo,
    }
}

pub(crate) const PRODUCTS: [Product; 13] = [
    product("sqlite", "BUSBAR_TEST_SQLITE_CDYLIB", "busbar-store-sqlite"),
    product("mysql", "BUSBAR_TEST_MYSQL_CDYLIB", "busbar-store-mysql"),
    product(
        "ws",
        "BUSBAR_TEST_TRANSPORT_WS_CDYLIB",
        "busbar-transport-ws",
    ),
    product(
        "grpc",
        "BUSBAR_TEST_TRANSPORT_GRPC_CDYLIB",
        "busbar-transport-grpc",
    ),
    product(
        "webhook-signature",
        "BUSBAR_TEST_AUTH_WEBHOOK_SIGNATURE_CDYLIB",
        "busbar-auth-webhook-signature",
    ),
    product(
        "webrequest",
        "BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB",
        "busbar-hook-webrequest",
    ),
    product("oidc", "BUSBAR_TEST_AUTH_OIDC_CDYLIB", "busbar-auth-oidc"),
    product(
        "sigv4",
        "BUSBAR_TEST_AUTH_SIGV4_CDYLIB",
        "busbar-auth-sigv4",
    ),
    product(
        "oauth",
        "BUSBAR_TEST_AUTH_OAUTH_CDYLIB",
        "busbar-auth-oauth",
    ),
    product(
        "export-prometheus",
        "BUSBAR_TEST_EXPORT_PROMETHEUS_CDYLIB",
        "busbar-export-prometheus",
    ),
    product(
        "export-webhook",
        "BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB",
        "busbar-export-webhook",
    ),
    product(
        "export-file",
        "BUSBAR_TEST_EXPORT_FILE_CDYLIB",
        "busbar-export-file",
    ),
    product(
        "export-otlp",
        "BUSBAR_TEST_EXPORT_OTLP_CDYLIB",
        "busbar-export-otlp",
    ),
];

/// A `busbar-plugin-test` example image and the variable that names it.
pub(crate) struct Example {
    pub(crate) example: &'static str,
    pub(crate) variable: &'static str,
}

const fn example(example: &'static str, variable: &'static str) -> Example {
    Example { example, variable }
}

pub(crate) const EXAMPLES: [Example; 18] = [
    example("recording_plane", "BUSBAR_TEST_PLANE_RECORDING_CDYLIB"),
    example("open_body_plane", "BUSBAR_TEST_OPEN_BODY_PLANE_CDYLIB"),
    example("ref_auth_image", "BUSBAR_TEST_REF_AUTH_CDYLIB"),
    example(
        "fixture_verifier_image",
        "BUSBAR_TEST_FIXTURE_VERIFIER_CDYLIB",
    ),
    example("ref_export_image", "BUSBAR_TEST_REF_EXPORT_CDYLIB"),
    example(
        "ref_export_pull_image",
        "BUSBAR_TEST_REF_EXPORT_PULL_CDYLIB",
    ),
    example(
        "ref_export_dest_image",
        "BUSBAR_TEST_REF_EXPORT_DEST_CDYLIB",
    ),
    example("ref_auth_io_image", "BUSBAR_TEST_REF_AUTH_IO_CDYLIB"),
    example(
        "ref_login_redirect_image",
        "BUSBAR_TEST_REF_LOGIN_REDIRECT_CDYLIB",
    ),
    example(
        "ref_login_credential_image",
        "BUSBAR_TEST_REF_LOGIN_CREDENTIAL_CDYLIB",
    ),
    example("fixture_store_image", "BUSBAR_TEST_FIXTURE_STORE_CDYLIB"),
    example(
        "fixture_store_second_image",
        "BUSBAR_TEST_FIXTURE_STORE_SECOND_CDYLIB",
    ),
    example("witness_plane", "BUSBAR_TEST_WITNESS_PLANE_CDYLIB"),
    example(
        "issuer_squat_plane",
        "BUSBAR_TEST_PLANE_ISSUER_SQUAT_CDYLIB",
    ),
    example(
        "delegate_squat_plane",
        "BUSBAR_TEST_PLANE_DELEGATE_SQUAT_CDYLIB",
    ),
    example("credential_plane", "BUSBAR_TEST_PLANE_CREDENTIAL_CDYLIB"),
    example("widgets_plane", "BUSBAR_TEST_PLANE_WIDGETS_CDYLIB"),
    example("replacement_hook", "BUSBAR_TEST_HOOK_REPLACEMENT_CDYLIB"),
];

/// One product row of the product vector.
pub(crate) struct Pin {
    pub(crate) repo: String,
    pub(crate) commit: String,
    pub(crate) package: String,
    pub(crate) image: String,
    pub(crate) alias: String,
    pub(crate) lock_sha256: String,
    pub(crate) sdk: String,
}

fn hex_of(value: &json::Value, len: usize, what: &str) -> Result<String, String> {
    value
        .as_str()
        .filter(|s| s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .map(str::to_owned)
        .ok_or_else(|| format!("{what} is not {len} lowercase hex digits"))
}

/// The one row of `pins` whose repo is `repo`, its SDK the row's own or the vector's.
pub(crate) fn product_pin(pins: &json::Value, repo: &str) -> Result<Pin, String> {
    let rows: Vec<&json::Value> = pins["products"]
        .as_array()
        .ok_or_else(|| format!("{PINS} has no products"))?
        .iter()
        .filter(|row| row["repo"].as_str() == Some(repo))
        .collect();
    let [row] = rows.as_slice() else {
        return Err(format!(
            "{repo} is not exactly one row of the product vector"
        ));
    };
    let text = |key: &str| {
        row[key]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("{repo}: the product vector row has no {key}"))
    };
    let sdk = if row["sdk"].is_null() {
        hex_of(&pins["sdk"], 40, "the product vector sdk")?
    } else {
        hex_of(&row["sdk"], 40, &format!("{repo} sdk"))?
    };
    Ok(Pin {
        repo: repo.to_owned(),
        commit: hex_of(&row["commit"], 40, &format!("{repo} commit"))?,
        package: text("package")?,
        image: text("image")?,
        alias: text("alias")?,
        lock_sha256: hex_of(&row["lock_sha256"], 64, &format!("{repo} lock_sha256"))?,
        sdk,
    })
}

/// The `--config` patches that point every busbar crate `lock` reaches at this tree's crate of the
/// same name (`members`: package name, directory), under both busbar source URLs.
pub(crate) fn contract_patches(
    members: &[(String, String)],
    lock: &str,
) -> Result<Vec<String>, String> {
    let doc = toml_edit::ImDocument::parse(lock).map_err(|error| format!("Cargo.lock: {error}"))?;
    let mut crates: Vec<&str> = doc
        .get("package")
        .and_then(toml_edit::Item::as_array_of_tables)
        .into_iter()
        .flat_map(|packages| packages.iter())
        .filter(|package| {
            package
                .get("source")
                .and_then(toml_edit::Item::as_str)
                .is_some_and(is_busbar_source)
        })
        .filter_map(|package| package.get("name").and_then(toml_edit::Item::as_str))
        .collect();
    crates.sort_unstable();
    crates.dedup();
    if crates.is_empty() {
        return Err("the lock names no busbar crate".to_owned());
    }
    let mut patches = Vec::new();
    for krate in crates {
        let dirs: Vec<&String> = members
            .iter()
            .filter(|(name, _)| name == krate)
            .map(|(_, dir)| dir)
            .collect();
        let [dir] = dirs.as_slice() else {
            return Err(format!("no single crate {krate} in this tree"));
        };
        for url in BUSBAR_URLS {
            patches.push(format!("--config=patch.\"{url}\".{krate}.path=\"{dir}\""));
        }
    }
    Ok(patches)
}

fn is_busbar_source(source: &str) -> bool {
    [
        "git+https://github.com/GetBusbar/busbar",
        "git+https://github.com/GetBusbar/busbar",
    ]
    .iter()
    .any(|prefix| {
        source.strip_prefix(prefix).is_some_and(|rest| {
            let rest = rest.strip_prefix(".git").unwrap_or(rest);
            rest.starts_with('?') || rest.starts_with('#')
        })
    })
}

/// This tree's crates: `crates/*` and `third_party/*` package names and directories.
fn members(root: &Path) -> Result<Vec<(String, String)>, String> {
    let mut members = Vec::new();
    for parent in ["crates", "third_party"] {
        // third_party/ exists only while a crate is vendored there (none today).
        if !root.join(parent).is_dir() {
            continue;
        }
        for dir in crate::sorted_entries(&root.join(parent))? {
            let Ok(text) = std::fs::read_to_string(dir.join("Cargo.toml")) else {
                continue;
            };
            let doc = toml_edit::ImDocument::parse(text.as_str())
                .map_err(|error| format!("{}: {error}", dir.display()))?;
            if let Some(name) = doc
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(toml_edit::Item::as_str)
            {
                members.push((name.to_owned(), dir.display().to_string()));
            }
        }
    }
    Ok(members)
}

/// The env file: `VARIABLE=path` per line, each path relative to `root` (artifacts travel by path).
pub(crate) fn env_file(root: &Path, entries: &[(String, PathBuf)]) -> Result<String, String> {
    let mut text = String::new();
    for (variable, path) in entries {
        let relative = path
            .strip_prefix(root)
            .map_err(|_| format!("{variable}: {} is outside the tree", path.display()))?;
        text.push_str(&format!("{variable}={}\n", relative.display()));
    }
    Ok(text)
}

/// The env file's entries, each path resolved against `base`.
pub(crate) fn read_env(text: &str, base: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    text.lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (variable, path) = line
                .split_once('=')
                .filter(|(variable, path)| !variable.is_empty() && !path.is_empty())
                .ok_or_else(|| format!("{ENV}: `{line}` is not VARIABLE=path"))?;
            Ok((variable.to_owned(), base.join(path)))
        })
        .collect()
}

/// The image `dist/default` assigns to the http carrier (`[package.metadata.busbar.carriers] http`).
pub(crate) fn http_carrier(manifest: &str) -> Option<String> {
    let doc = toml_edit::ImDocument::parse(manifest).ok()?;
    doc.get("package")?
        .get("metadata")?
        .get("busbar")?
        .get("carriers")?
        .get("http")?
        .as_str()
        .map(str::to_owned)
}

/// The fixture key's Ed25519 public half, lowercase hex.
pub(crate) fn fixture_public_key() -> Result<String, String> {
    let key = busbar_contract::crypto::ed25519::SigningKey::from_seed(&FIXTURE_SEED)
        .map_err(|error| format!("the fixture key: {error:?}"))?;
    Ok(key
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// What the native-listener configuration names.
pub(crate) struct NativeListener<'a> {
    pub(crate) repo: &'a str,
    pub(crate) db: &'a str,
    pub(crate) plugins: &'a str,
    pub(crate) public_key: &'a str,
    pub(crate) sha256: &'a str,
}

fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The native-listener `config.yaml` (JSON, which is YAML): the packed store, trusted by its key alone.
pub(crate) fn native_listener_config(fixture: &NativeListener<'_>) -> String {
    let store = quote(fixture.repo);
    let url = quote(&format!(
        "https://distribution-fixtures.example/{}.tar.gz",
        fixture.repo
    ));
    format!(
        "{{\"auth\":{{\"chain\":[\"anonymous\"]}},\
         \"store\":{{\"module\":{store},\"settings\":{{\"db_path\":{db}}}}},\
         \"listen\":\"127.0.0.1:8080\",\
         \"plugins\":{{\"enabled\":true,\"dir\":{plugins},\
         \"trust\":{{\"publishers\":[{{\"name\":{publisher},\"plugins\":[{store}],\"keys\":[{{\"public_key\":{key},\"revoked\":false}}]}}],\"allow_untrusted\":false}},\
         \"fetch\":[{{\"url\":{url},\"sha256\":{sha}}}]}}}}\n",
        db = quote(fixture.db),
        plugins = quote(fixture.plugins),
        publisher = quote(FIXTURE_PUBLISHER),
        key = quote(fixture.public_key),
        sha = quote(fixture.sha256),
    )
}

fn run(command: &mut Command, what: &str) -> Result<(), String> {
    let status = command
        .status()
        .map_err(|error| format!("{what}: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{what}: {status}"))
    }
}

/// Whether a source's `.busbar-ref` declares the cohort SDK `pin_sdk`. The first word is the engine revision:
/// the pinned sha itself, `candidate`, or the fleet-standard `engine-green` tag (the line reads
/// `engine-green <version>`), which names `engine_green` (the tag resolved to its commit).
pub(crate) fn declared_sdk_matches(
    reference: &str,
    pin_sdk: &str,
    engine_green: Option<&str>,
) -> bool {
    let declared = reference.split_whitespace().next().unwrap_or_default();
    declared == pin_sdk
        || declared == "candidate"
        || (declared == "engine-green" && engine_green == Some(pin_sdk))
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(busbar_contract::sha256_hex(&bytes))
}

fn git_is_ancestor(dir: &Path, ancestor: &str, descendant: &str) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["merge-base", "--is-ancestor", ancestor, descendant])
        .status()
        .is_ok_and(|s| s.success())
}

fn git_out(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// The one cargo target directory every image build shares (the product rows, the native-listener pack
/// tool, the in-tree examples): a crate they have in common compiles once per job. Each image keeps its
/// own file (distinct product image names, examples under `examples/`).
pub(crate) fn build_dir(root: &Path) -> PathBuf {
    root.join(OUT).join("build")
}

/// The product row's image, built against this tree.
fn build_product(
    root: &Path,
    pins: &json::Value,
    members: &[(String, String)],
    row: &Product,
    house: &mut Vec<String>,
) -> Result<PathBuf, String> {
    let pin = product_pin(pins, row.repo)?;
    let source = root.join(OUT).join("src").join(row.repo);
    // Every run starts from an empty folder (2A-sec): a reused folder could carry untracked or ignored
    // files into the build.
    if source.exists() {
        std::fs::remove_dir_all(&source)
            .map_err(|error| format!("{}: {error}", source.display()))?;
    }
    std::fs::create_dir_all(&source).map_err(|error| format!("{}: {error}", source.display()))?;
    let forge = std::env::var("TEST_LIBS_GIT").unwrap_or_else(|_| {
        format!(
            "{}/GetBusbar",
            std::env::var("CI_SERVER_URL")
                .unwrap_or_default()
                .trim_end_matches('/')
        )
    });
    let git = |args: &[&str]| {
        let mut command = Command::new("git");
        command.arg("-C").arg(&source).args(args);
        command
    };
    run(&mut git(&["init", "-q"]), "git init")?;
    let url = format!("{forge}/{}.git", row.repo);
    run(
        &mut git(&["fetch", "-q", "--depth", "1", &url, &pin.commit]),
        &format!("{} at {} could not be fetched", row.repo, pin.commit),
    )?;
    run(&mut git(&["checkout", "-q", "FETCH_HEAD"]), "git checkout")?;
    if git_out(&source, &["rev-parse", "HEAD"]).as_deref() != Some(pin.commit.as_str())
        || git_out(
            &source,
            &[
                "status",
                "--porcelain",
                "--untracked-files=all",
                "--ignored",
            ],
        )
        .as_deref()
            != Some("")
    {
        return Err(format!("{} is not the pinned source", source.display()));
    }
    let lock = source.join("Cargo.lock");
    if sha256_file(&lock)? != pin.lock_sha256 {
        return Err(format!("{} lock differs from its pin", pin.repo));
    }
    let reference = std::fs::read_to_string(source.join(".busbar-ref")).unwrap_or_default();
    let engine_green = git_out(
        root,
        &[
            "rev-parse",
            "-q",
            "--verify",
            "refs/tags/engine-green^{commit}",
        ],
    );
    let resolved = engine_green.as_deref().map(|eg| {
        if git_is_ancestor(root, &pin.sdk, eg) {
            pin.sdk.as_str()
        } else {
            eg
        }
    });
    if !declared_sdk_matches(&reference, &pin.sdk, resolved) {
        return Err(format!(
            "{} source SDK differs from the declared product cohort",
            row.repo
        ));
    }
    let lock_text =
        std::fs::read_to_string(&lock).map_err(|error| format!("{}: {error}", lock.display()))?;
    let patches =
        contract_patches(members, &lock_text).map_err(|error| format!("{}: {error}", row.repo))?;
    let locked = use_committed_lock(root, &source, row.repo, &pin.lock_sha256, &patches);
    if !locked && strict_locks() {
        restore_lock(&source)?;
        return Err(format!(
            "{} has no fresh committed patched lock in {LOCKS} (TEST_LIBS_LOCKS=strict)",
            row.repo
        ));
    }
    let target = build_dir(root);
    let target_triple = test_target();
    let built = build_command(target_triple.as_deref())
        .args(locked.then_some("--locked"))
        .arg("--manifest-path")
        .arg(source.join("Cargo.toml"))
        .args([
            "-p",
            pin.package.as_str(),
            "--lib",
            "--features",
            "dropped-in",
            "--target-dir",
        ])
        .arg(&target)
        .args(&patches)
        .status();
    if !locked {
        keep_stale_lock(root, &source, row.repo, &pin.lock_sha256);
    }
    restore_lock(&source)?;
    let contract = git_out(root, &["rev-parse", "HEAD"]).unwrap_or_default();
    if !built.is_ok_and(|status| status.success()) {
        return Err(format!(
            "{} does not build against this tree's contract ({contract})",
            row.repo
        ));
    }
    let image = image_dir(&target, target_triple.as_deref())
        .join(target_image(&pin.image, target_triple.as_deref())?);
    if !image.is_file() {
        return Err(format!("{} built no {}", pin.package, pin.image));
    }
    house.push(format!(
        "{{\"name\":{},\"variable\":{},\"repo\":{},\"commit\":{},\"sdk\":{},\"contract\":{},\"profile\":\"debug\",\"features\":[\"dropped-in\"],\"trust\":\"actual test fixture; not signed shipping evidence\"}}",
        quote(row.name),
        quote(row.variable),
        quote(row.repo),
        quote(&pin.commit),
        quote(&pin.sdk),
        quote(&contract),
    ));
    Ok(image)
}

/// Puts the committed patched lock of `repo` in place of the pinned one when its base is the pin's and
/// cargo accepts it unchanged (`cargo metadata --locked` with the same patches); otherwise leaves the
/// pinned lock and says why. True when the build may run `--locked`.
fn use_committed_lock(
    root: &Path,
    source: &Path,
    repo: &str,
    pin_lock_sha256: &str,
    patches: &[String],
) -> bool {
    let (lock, base) = committed_lock(root, repo);
    let base = std::fs::read_to_string(&base).unwrap_or_default();
    if !lock.is_file() || !lock_base_matches(&base, pin_lock_sha256) {
        println!("test-libs: {repo}: no committed patched lock for this pin, resolving live");
        return false;
    }
    if std::fs::copy(&lock, source.join("Cargo.lock")).is_err() {
        println!("test-libs: {repo}: the committed lock could not be copied, resolving live");
        return false;
    }
    let accepted = Command::new("cargo")
        .args([
            "metadata",
            "--locked",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(source.join("Cargo.toml"))
        .args(patches)
        .stdout(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !accepted {
        println!(
            "test-libs: {repo}: the committed patched lock is stale for this tree, resolving live"
        );
        let _ = restore_lock(source);
    }
    accepted
}

/// The lock cargo wrote for `repo` (resolved live) and its base, for a commit to `ci/test-libs/`.
fn keep_stale_lock(root: &Path, source: &Path, repo: &str, pin_lock_sha256: &str) {
    let dir = root.join(STALE_LOCKS);
    let kept = std::fs::create_dir_all(&dir)
        .and_then(|()| {
            std::fs::copy(
                source.join("Cargo.lock"),
                dir.join(format!("{repo}.Cargo.lock")),
            )
        })
        .and_then(|_| {
            std::fs::write(
                dir.join(format!("{repo}.base")),
                format!("{pin_lock_sha256}\n"),
            )
        });
    match kept {
        Ok(()) => println!(
            "test-libs: {repo}: STALE LOCK, resolved live; commit {STALE_LOCKS}/{repo}.* to {LOCKS}/"
        ),
        Err(error) => eprintln!("test-libs: {repo}: the resolved lock was not kept: {error}"),
    }
}

/// The pinned lock back in the product source.
fn restore_lock(source: &Path) -> Result<(), String> {
    run(
        Command::new("git")
            .arg("-C")
            .arg(source)
            .args(["checkout", "-q", "--", "Cargo.lock"]),
        "restore the pinned lock",
    )
}

/// The sqlite image packed, signed with the fixture key, and the configuration that trusts it.
fn build_native_listener(root: &Path, pins: &json::Value, store: &Path) -> Result<PathBuf, String> {
    let repo = "busbar-store-sqlite";
    let pin = product_pin(pins, repo)?;
    let manifest = std::fs::read_to_string(root.join("dist/default/Cargo.toml"))
        .map_err(|error| format!("dist/default/Cargo.toml: {error}"))?;
    let identity = http_carrier(&manifest)
        .ok_or_else(|| "dist/default assigns no image to the http carrier".to_owned())?;
    let out = root.join(OUT).join("native-listener-fixture");
    run(
        Command::new("cargo")
            .args(["build", "--locked", "--manifest-path"])
            .arg(root.join("Cargo.toml"))
            .args([
                "-p",
                "busbar-plugin-loader",
                "--features",
                "pack",
                "--bin",
                "busbar-plugin-pack",
                "--target-dir",
            ])
            .arg(build_dir(root)),
        "build busbar-plugin-pack",
    )?;
    let dir = out.join("fixture");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("plugins"))
        .map_err(|error| format!("{}: {error}", dir.display()))?;
    let archive = dir.join("plugins").join(format!("{repo}.tar.gz"));
    let seed: String = FIXTURE_SEED.iter().map(|b| format!("{b:02x}")).collect();
    run(
        Command::new(build_dir(root).join("debug/busbar-plugin-pack"))
            .env("BUSBAR_SIGN_KEY", seed)
            .arg("pack")
            .arg("--lib")
            .arg(store)
            .args([
                "--name",
                repo,
                "--alias",
                pin.alias.as_str(),
                "--kind",
                "store",
                "--publisher",
                FIXTURE_PUBLISHER,
                "--out",
            ])
            .arg(&archive),
        "pack the sqlite image",
    )?;
    let config = native_listener_config(&NativeListener {
        repo,
        db: &dir.join("application.sqlite").display().to_string(),
        plugins: &dir.join("plugins").display().to_string(),
        public_key: &fixture_public_key()?,
        sha256: &sha256_file(&archive)?,
    });
    let write = |name: &str, text: &str| {
        std::fs::write(dir.join(name), text).map_err(|error| format!("{name}: {error}"))
    };
    write("config.yaml", &config)?;
    write("transport-identity", &format!("{identity}\n"))?;
    Ok(dir)
}

/// The in-tree example images (one cargo invocation) and the loader's examples.
fn build_examples(root: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let target = build_dir(root);
    let triple = test_target();
    let mut command = build_command(triple.as_deref());
    command
        .args(["--locked", "--manifest-path"])
        .arg(root.join("Cargo.toml"))
        .args(["-p", "busbar-plugin-test"]);
    for set in &EXAMPLES {
        command.args(["--example", set.example]);
    }
    run(
        command.arg("--target-dir").arg(&target),
        "build the busbar-plugin-test examples",
    )?;
    run(
        build_command(triple.as_deref())
            .args(["--locked", "--manifest-path"])
            .arg(root.join("Cargo.toml"))
            .args(["-p", "busbar-plugin-loader", "--examples"]),
        "build the busbar-plugin-loader examples",
    )?;
    let mut images = Vec::new();
    for set in &EXAMPLES {
        let image = image_dir(&target, triple.as_deref()).join(format!(
            "examples/lib{}{}",
            set.example,
            target_dll_suffix(triple.as_deref())?
        ));
        if !image.is_file() {
            return Err(format!("busbar-plugin-test built no {}", image.display()));
        }
        images.push((set.variable.to_owned(), image));
    }
    Ok(images)
}

/// Whether this run provisions the bundle's rows (the companion product images and the native-listener fixture):
/// the release candidate, as `.bundle-tests` (busbar-ci templates/bundle.yml) runs the bundle's tests, that is a
/// signing environment AND a tag; or an explicit `TEST_LIBS_BUNDLE=1` (exactly `1`, anything else is no), which the
/// corev3-profile MR pipelines set so the root suite's product-image rows have their images. Every other engine dev,
/// MR and train pipeline builds the in-tree kind fixtures alone (OWNER R5); the dev release rehearsal (a signing
/// environment, no tag) runs no bundle test.
pub(crate) fn provisions_bundle(var: impl Fn(&str) -> Option<String>) -> bool {
    let set = |name: &str| var(name).is_some_and(|value| !value.is_empty());
    let protected_dev = var("CI_PIPELINE_SOURCE").as_deref() == Some("push")
        && var("CI_COMMIT_BRANCH").as_deref() == Some("dev")
        && var("CI_COMMIT_REF_PROTECTED").as_deref() == Some("true");
    (set("SIGN_ENV") && set("CI_COMMIT_TAG"))
        || protected_dev
        || var("TEST_LIBS_BUNDLE").as_deref() == Some("1")
}

/// The bundle's rows: each product image at its pin, built against this tree, and the native-listener fixture packed
/// from the sqlite one. Release candidate only ([`provisions_bundle`]).
fn bundle_rows(
    root: &Path,
    entries: &mut Vec<(String, PathBuf)>,
    house: &mut Vec<String>,
    findings: &mut Vec<String>,
) -> Result<(), String> {
    let pins = std::fs::read(root.join(PINS)).map_err(|error| format!("{PINS}: {error}"))?;
    let pins = json::parse_value(&pins).map_err(|error| format!("{PINS}: {error}"))?;
    let members = members(root)?;
    for row in &PRODUCTS {
        match build_product(root, &pins, &members, row, house) {
            Ok(image) => entries.push((row.variable.to_owned(), image)),
            Err(error) => findings.push(format!(
                "test-libs: {} ({}) NOT provisioned: {error}",
                row.name, row.variable
            )),
        }
    }
    let store = entries
        .iter()
        .find(|(variable, _)| variable == "BUSBAR_TEST_SQLITE_CDYLIB")
        .map(|(_, image)| image.clone());
    match store {
        Some(store) => match build_native_listener(root, &pins, &store) {
            Ok(dir) => entries.push((NATIVE_LISTENER_VARIABLE.to_owned(), dir)),
            Err(error) => findings.push(format!(
                "test-libs: native-listener-fixture NOT provisioned: {error}"
            )),
        },
        None => findings.push("test-libs: native-listener-fixture needs the sqlite row".to_owned()),
    }
    Ok(())
}

/// `test-libs`: build every image this pipeline's tests read and write the env file; each miss is one finding.
pub(crate) fn test_libs(root: &Path) -> Outcome {
    keep_canonical_text(root);
    let mut findings = Vec::new();
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    let mut house = Vec::new();
    if provisions_bundle(|name| std::env::var(name).ok()) {
        bundle_rows(root, &mut entries, &mut house, &mut findings)?;
    } else {
        println!(
            "test-libs: engine pipeline: the in-tree kind fixtures only; no companion plugin is built \
             (OWNER R5: the product rows and the native-listener fixture are the release candidate's bundle tests)"
        );
    }
    match build_examples(root) {
        Ok(images) => entries.extend(images),
        Err(error) => findings.push(format!(
            "test-libs: in-tree examples NOT provisioned: {error}"
        )),
    }
    std::fs::create_dir_all(root.join(OUT)).map_err(|error| format!("{OUT}: {error}"))?;
    std::fs::write(root.join(ENV), env_file(root, &entries)?)
        .map_err(|error| format!("{ENV}: {error}"))?;
    let reports = root.join("ci-reports/house");
    std::fs::create_dir_all(&reports).map_err(|error| format!("ci-reports/house: {error}"))?;
    let mut sums = String::new();
    for (_, path) in &entries {
        if path.is_file() {
            sums.push_str(&format!("{}  {}\n", sha256_file(path)?, path.display()));
        }
    }
    let write = |name: &str, text: String| {
        std::fs::write(reports.join(name), text).map_err(|error| format!("{name}: {error}"))
    };
    write("test-libs.sha256", sums)?;
    write(
        "source.jsonl",
        house.iter().map(|line| format!("{line}\n")).collect(),
    )?;
    for (variable, path) in &entries {
        println!(
            "test-libs: {variable}={} (built from this tree's contract; not shipping evidence)",
            path.display()
        );
    }
    Ok(findings)
}

/// Refuse an engine-only fixture manifest when the consumer runs bundle tests.
fn require_bundle_env(entries: &[(String, PathBuf)]) -> Result<(), String> {
    let missing: Vec<_> = PRODUCTS
        .iter()
        .map(|row| row.variable)
        .chain(std::iter::once(NATIVE_LISTENER_VARIABLE))
        .filter(|variable| !entries.iter().any(|(name, _)| name.as_str() == *variable))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!("{ENV}: bundle test images missing: {}; provision test-libs with TEST_LIBS_BUNDLE=1 before running the root suite", missing.join(", ")))
}

/// `with-test-libs <command>...`: run the command with the env file's variables; its status is ours.
pub(crate) fn with_test_libs(args: &[String]) -> Result<i32, String> {
    let (program, rest) = args
        .split_first()
        .ok_or_else(|| "usage: busbar-ci-checks with-test-libs <command>...".to_owned())?;
    let base =
        std::env::current_dir().map_err(|error| format!("the current directory: {error}"))?;
    let text = std::fs::read_to_string(base.join(ENV))
        .map_err(|error| format!("{ENV}: {error} (the test-libs job writes it)"))?;
    let entries = read_env(&text, &base)?;
    if provisions_bundle(|name| std::env::var(name).ok()) {
        require_bundle_env(&entries)?;
    }
    let status = Command::new(program)
        .args(rest)
        .envs(entries)
        .status()
        .map_err(|error| format!("{program}: {error}"))?;
    Ok(status.code().unwrap_or(1))
}
/// The target's shared-library suffix: `.so` for linux, `.dylib` for apple, `.dll` for windows; the
/// host's when unset.
fn target_dll_suffix(target: Option<&str>) -> Result<&'static str, String> {
    let Some(target) = target else {
        return Ok(std::env::consts::DLL_SUFFIX);
    };
    if target.contains("-linux-") {
        Ok(".so")
    } else if target.contains("-apple-") {
        Ok(".dylib")
    } else if target.contains("-windows-") {
        Ok(".dll")
    } else {
        Err(format!(
            "TEST_LIBS_TARGET {target}: no known shared-library suffix"
        ))
    }
}

/// Where cargo puts the debug images: `<target-dir>/debug`, or `<target-dir>/<triple>/debug` under
/// `--target`.
fn image_dir(target_dir: &Path, target: Option<&str>) -> PathBuf {
    match target {
        Some(triple) => target_dir.join(triple).join("debug"),
        None => target_dir.join("debug"),
    }
}

/// The pins name the Linux image (`lib<name>.so`); cargo names the cdylib for the target it builds for
/// (the host when unset: `lib<name>.dylib` on macOS, the native Mac CI lane).
fn target_image(image: &str, target: Option<&str>) -> Result<String, String> {
    match image.strip_suffix(".so") {
        Some(stem) => Ok(format!("{stem}{}", target_dll_suffix(target)?)),
        None => Ok(image.to_owned()),
    }
}

/// `--target <triple>` for every cargo build of a target image; nothing when unset.
fn target_args(target: Option<&str>) -> Vec<String> {
    target
        .map(|triple| vec!["--target".to_owned(), triple.to_owned()])
        .unwrap_or_default()
}

/// The words of the cargo that builds target images: `TEST_LIBS_CARGO` (a program such as
/// `cargo-zigbuild`, or `cargo zigbuild`), else `cargo`.
fn cargo_words(spec: Option<&str>) -> Vec<String> {
    let words: Vec<String> = spec
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    if words.is_empty() {
        vec!["cargo".to_owned()]
    } else {
        words
    }
}

/// `TEST_LIBS_TARGET`, when set and not empty.
fn test_target() -> Option<String> {
    std::env::var("TEST_LIBS_TARGET")
        .ok()
        .filter(|triple| !triple.is_empty())
}

/// `cargo build [--target T]` for an image of the target (the `TEST_LIBS_CARGO` override applies).
fn build_command(target: Option<&str>) -> Command {
    let spec = std::env::var("TEST_LIBS_CARGO").ok();
    let words = cargo_words(spec.as_deref());
    let mut command = Command::new(&words[0]);
    command
        .args(&words[1..])
        .arg("build")
        .args(target_args(target));
    command
}

#[cfg(test)]
#[path = "test_libs_tests.rs"]
mod tests;
