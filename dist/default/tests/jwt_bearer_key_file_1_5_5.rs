// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.5.5 jwt-bearer key-file credential migrates automatically (LIFECYCLE-A-PLAN §WP2, owner
//! ruling 2026-11-17), now through the linked MIN-3 oauth auth image. A 1.5.5 provider whose
//! `api_key` resolves to a FILENAME (not inline JSON) settles to an explicit `{file: <path>}`
//! reference: the first boot writes it back and re-executes, and the restarted boot reads the key
//! through the file secret source. A symlink is followed and the path is kept verbatim (spaces
//! included); a device is refused at the first boot's write-back by core's leak guard
//! (LEGACY-KEYFILE-MARKER r2 A-M2, `root::min3_boot::guard_legacy_marks`), and an over-bound file by
//! the file secret source on the restarted boot. (P095-16; the deleted cfg-gated file of the same
//! name, 5eea7e6103, re-proven on the native path.)

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;

use std::path::{Path, PathBuf};

/// A service account in the shape the jwt-bearer style accepts (auth-oauth's own test key shape).
const SERVICE_ACCOUNT: &str = r#"{"type":"service_account","client_email":"sa@p.iam","token_uri":"https://127.0.0.1:9/token","private_key":"-----BEGIN PRIVATE KEY-----\nAAEC\nAw==\n-----END PRIVATE KEY-----\n"}"#;

fn workdir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "busbar-jwt-key-file-{}-{tag}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Write a 1.5.5 document whose jwt-bearer provider's `api_key` is `{env: SA_PATH}` and run
/// standalone `busbar-migrate` with `SA_PATH` holding `key_path`.
fn write_and_migrate_1_5_5(
    dir: &Path,
    key_path: &Path,
) -> (Result<Vec<String>, String>, u16, u16, String) {
    static SA_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    // A 1.5.5 document (no `config_version`): loopback listeners accepted in the clear, the
    // operator credential in the form 1.6 reads (`settings: {sha256}`; a `token:` is refused by
    // ADMIN-TOKEN-MIGRATE and is not this file's subject) and a `keys` chain, so the only provider
    // credential in it is the jwt-bearer one.
    let signing = common::chat_spend::signing_key(dir);
    let digest = busbar_contract::redacted::sha256_hex(common::chat_spend::ADMIN_TOKEN.as_bytes());
    let config = dir.join("config.yaml");
    let written = format!(
        "listen: \"127.0.0.1:{data}\"\nadmin_listen: \"127.0.0.1:{admin}\"\n\
         listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}\n\
         admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}\n\
         admin_require_mtls: false\nstore: {{ module: memory }}\n\
         identity-providers:\n  admin-tokens:\n    module: admin-tokens\n    \
         settings: {{ sha256: \"{digest}\" }}\n\
         auth:\n  chain: [keys]\n  signing_key: {{ file: \"{signing}\" }}\n  \
         admin_auth: [admin-tokens]\n\
         providers:\n  mock:\n    api_key: {{ env: SA_PATH }}\n    auth: jwt-bearer\n\
         models:\n  test-model:\n    provider: mock\n",
        signing = signing.display(),
    );
    std::fs::write(&config, &written).unwrap();
    let providers = dir.join("providers.yaml");
    // `error_map` is required on a written catalog entry (the llm plane's D_PROVIDER_SCHEMA).
    std::fs::write(
        &providers,
        "mock:\n  protocol: openai\n  base_url: \"http://127.0.0.1:9\"\n  error_map: {}\n",
    )
    .unwrap();
    let path = key_path.to_str().expect("a UTF-8 test path").to_owned();
    let _guard = SA_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _ = common::boot::recovery_key();
    let prior = std::env::var_os("SA_PATH");
    std::env::set_var("SA_PATH", &path);
    let migrated = busbar_migrate::migrate_file(&config, false)
        .map(|(_, report)| report)
        .map_err(|e| e.to_string());
    match prior {
        Some(prev) => std::env::set_var("SA_PATH", prev),
        None => std::env::remove_var("SA_PATH"),
    }
    (migrated, data, admin, written)
}

/// Migrate and boot a 1.5.5 document whose jwt-bearer provider's `api_key` is `{env: SA_PATH}`
/// with `SA_PATH` holding `key_path`.
fn boot_1_5_5(dir: &Path, key_path: &Path) -> common::chat_spend::Gateway {
    let (migrated, data, admin, _) = write_and_migrate_1_5_5(dir, key_path);
    migrated.unwrap_or_else(|e| panic!("busbar-migrate failed: {e}"));
    let path = key_path.to_str().expect("a UTF-8 test path").to_owned();
    common::chat_spend::Gateway::spawn(
        dir,
        &dir.join("config.yaml"),
        &dir.join("providers.yaml"),
        data,
        admin,
        &[("SA_PATH", &path)],
    )
}

/// The migrated config.yaml names `key_path` verbatim as a file reference and no longer the
/// historical environment reference.
fn assert_converted(dir: &Path, key_path: &Path) {
    let migrated = std::fs::read_to_string(dir.join("config.yaml")).unwrap();
    let path = key_path.to_str().unwrap();
    assert!(
        migrated.contains("file:") && migrated.contains(path),
        "the credential became a file reference to {path:?}:\n{migrated}"
    );
    assert!(
        !migrated.contains("SA_PATH"),
        "the historical filename reference is gone:\n{migrated}"
    );
    assert!(
        !migrated.contains("BEGIN PRIVATE KEY"),
        "the key text itself is never written into the configuration:\n{migrated}"
    );
}

#[test]
fn a_symlinked_1_5_5_key_file_converts_and_serves_after_the_restart() {
    let dir = workdir("symlink");
    let key = dir.join("sa.json");
    std::fs::write(&key, SERVICE_ACCOUNT).unwrap();
    let link = dir.join("sa-link.json");
    std::os::unix::fs::symlink(&key, &link).unwrap();
    let mut gateway = boot_1_5_5(&dir, &link);
    gateway
        .ready()
        .unwrap_or_else(|log| panic!("the converted key file serves; log:\n{log}"));
    // The reference names the path the 1.5.5 credential resolved to, verbatim (the link, never a
    // path core invented), and that path resolves to the regular key file the restart read.
    assert_converted(&dir, &link);
    assert!(
        std::fs::symlink_metadata(&link).is_ok_and(|meta| meta.file_type().is_symlink())
            && std::fs::metadata(&link).is_ok_and(|meta| meta.is_file())
            && std::fs::canonicalize(&link).unwrap() == std::fs::canonicalize(&key).unwrap(),
        "the settled reference resolves to the regular key file"
    );
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_1_5_5_key_file_name_with_spaces_is_kept_verbatim_and_serves() {
    let dir = workdir("spaces");
    let key = dir.join(" sa key.json ");
    std::fs::write(&key, SERVICE_ACCOUNT).unwrap();
    let mut gateway = boot_1_5_5(&dir, &key);
    gateway
        .ready()
        .unwrap_or_else(|log| panic!("the verbatim path serves; log:\n{log}"));
    assert_converted(&dir, &key);
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
}

/// LEGACY-KEYFILE-MARKER r2 condition A-M2: a source that names no existing regular file (here a
/// device) is refused at the first boot's write-back by core's leak guard, before anything is
/// written; config.yaml keeps its 1.5.5 text and no key text is echoed.
#[test]
fn a_1_5_5_key_file_that_is_a_device_is_refused_at_the_write_back() {
    let dir = workdir("device");
    let device = Path::new("/dev/zero");
    let (migrated, _, _, written) = write_and_migrate_1_5_5(&dir, device);
    let err =
        migrated.expect_err("busbar-migrate refuses a credential that is not an existing key file");
    assert!(
        err.contains("was not converted to an existing key file"),
        "the leak guard's refusal; err:\n{err}"
    );
    assert!(
        !err.contains("BEGIN PRIVATE KEY"),
        "no key text is echoed; err:\n{err}"
    );
    // Byte for byte the 1.5.5 text (its `signing_key: {file: ..}` included): the credential is
    // still `{env: SA_PATH}`, no `{file: /dev/zero}` and no stamp were written.
    let kept = std::fs::read_to_string(dir.join("config.yaml")).unwrap();
    assert_eq!(kept, written, "nothing was written back");
    assert!(
        !dir.join("config.yaml.1.5.5").exists(),
        "no upgrade backup: the file was never rewritten"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An over-bound regular file passes the write-back (it is an existing regular file), converts,
/// and is then refused by the restarted boot when the file secret source refuses it over its bound
/// (A-M2; the boot error states the refusal's class, not the source's text, SA-14); no key
/// text is echoed and the gateway never serves.
#[test]
fn a_1_5_5_key_file_over_the_secret_file_bound_is_refused_after_the_restart() {
    let dir = workdir("oversize");
    let big = dir.join("big.json");
    std::fs::File::create(&big)
        .unwrap()
        .set_len(busbar_contract::records::size_limits::HARD_MAX_BYTES + 1)
        .unwrap();
    let mut gateway = boot_1_5_5(&dir, &big);
    let log = gateway
        .ready()
        .expect_err("the restarted boot refuses the over-bound key file");
    // The file secret source refuses the over-bound file REFUSED R_INVALID; core states only that
    // refusal's class in fixed core text (SA-14: a secret plugin's own refusal text, here its bound
    // line, is never relayed into the boot error), and the unresolved provider credential refuses
    // the restarted boot (BUSBAR-8020).
    let class = busbar_contract::secret::SecretRefused::class_text(
        busbar_contract::secret::codes::ERROR_KIND_INVALID,
    );
    assert!(
        log.contains("BUSBAR-8020")
            && log.contains("provider 'mock' api_key (secret module 'file') did not resolve")
            && log.contains(class),
        "the file secret source's refusal of the over-bound file, by its class {class:?}; log:\n{log}"
    );
    assert!(
        !log.contains("is larger than"),
        "the source's own refusal text is not relayed (SA-14); log:\n{log}"
    );
    assert!(
        !log.contains("BEGIN PRIVATE KEY"),
        "no key text is echoed; log:\n{log}"
    );
    // Refused AFTER the restart: the first boot converted the credential to the file reference.
    assert_converted(&dir, &big);
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
}
