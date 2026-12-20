// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! UPG-FIXTURE-CASES (audit P2-C3). Fixtures of this suite were rewritten from the 1.5.5 shape to
//! the 1.6 shape after 1.6 refused them: the rewrite hid a refusal of a document an operator really
//! holds. Start with the original unstamped document, migrate it with the standalone tool,
//! then boot the gateway. Fix any failure to migrate in `busbar-migrate`, preserving the fixture.
//! (1.5.5 had no MCP plane, so no `mcp:` or
//! `tools:` document is a 1.5.5 one; those cases are gone.)
//!
//! | rewritten fixture | the case that boots its original |
//! |---|---|
//! | the FIPS boot-smoke config (busbar-release `ci/build.yml`, DECISIONS-LOG L1060) | `a_1_5_5_boot_smoke_config_boots_migrated_and_serves_healthz` |
//! | the smoke's `--providers` flag (1.5.5 had none; refused by design, §A3 1) | `an_unstamped_document_with_providers_flag_is_refused_and_left_untouched` |

#![cfg(unix)]
#![cfg(all(linked_section_pools, linked_section_tools))]

use crate::common;

use std::path::PathBuf;

fn workdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-upgrade-1-5-5-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// The boot smoke's config as the 1.5.5 smoke wrote it: no `config_version`, the operator token's
/// hash from the environment, the empty providers catalog `{}` beside it.
fn smoke_config_1_5_5(dir: &std::path::Path, data: u16, admin: u16) -> PathBuf {
    let signing = common::chat_spend::signing_key(dir);
    std::fs::write(dir.join("providers.yaml"), "{}\n").expect("write providers.yaml");
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "listen: \"127.0.0.1:{data}\"
listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback boot smoke\" }}
admin_listen: \"127.0.0.1:{admin}\"
admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback boot smoke\" }}
store: {{ module: memory }}
identity-providers:
  admin-tokens: {{ module: admin-tokens, settings: {{ sha256: \"${{BUSBAR_ADMIN_TOKEN_SHA256}}\" }} }}
auth:
  chain: [keys]
  signing_key: {{ file: \"{}\" }}
  admin_auth: [admin-tokens]
",
            signing.display()
        ),
    )
    .expect("write config.yaml");
    config
}

const SMOKE_TOKEN_SHA256: &str = "b387a02d0dd7775ab8eb2746fb8fef4e062f958417c0b32fc18dbd84ee370723";

/// The FIPS boot smoke's 1.5.5 document, started the way 1.5.5 started it (no `--providers`: 1.5.5
/// had no such flag): it boots migrated, answers `/healthz`, and is stamped.
#[test]
fn a_1_5_5_boot_smoke_config_boots_migrated_and_serves_healthz() {
    let dir = workdir("smoke");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let config = smoke_config_1_5_5(&dir, data, admin);
    {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let prior = std::env::var_os("BUSBAR_ADMIN_TOKEN_SHA256");
        std::env::set_var("BUSBAR_ADMIN_TOKEN_SHA256", SMOKE_TOKEN_SHA256);
        let _ = common::boot::migrate(&config);
        match prior {
            Some(prev) => std::env::set_var("BUSBAR_ADMIN_TOKEN_SHA256", prev),
            None => std::env::remove_var("BUSBAR_ADMIN_TOKEN_SHA256"),
        }
    }
    let log = dir.join("gateway.log");
    let out = std::fs::File::create(&log).expect("log file");
    let child = std::process::Command::new(common::boot::exe())
        .arg("-c")
        .arg(&config)
        .env_remove("BUSBAR_PROVIDERS")
        .env("BUSBAR_ADMIN_TOKEN_SHA256", SMOKE_TOKEN_SHA256)
        .stdin(std::process::Stdio::null())
        .stdout(out.try_clone().expect("log handle"))
        .stderr(out)
        .spawn()
        .expect("spawn busbar");
    let mut node = common::chat_spend::Gateway {
        child,
        log,
        data,
        admin,
    };
    node.ready()
        .unwrap_or_else(|log| panic!("the 1.5.5 smoke document boots migrated; log:\n{log}"));
    let migrated = std::fs::read_to_string(&config).expect("config.yaml");
    assert!(
        migrated.contains("config_version"),
        "the standalone migrator stamped the smoke document:\n{migrated}"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--providers` on an unstamped document is refused with the upgrade's own text (1.5.5 had no
/// such flag, so no 1.5.5 document is started with it) and nothing is written: the document stays
/// byte-identical.
#[test]
fn an_unstamped_document_with_providers_flag_is_refused_and_left_untouched() {
    let dir = workdir("smoke-providers");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let config = smoke_config_1_5_5(&dir, data, admin);
    let before = std::fs::read(&config).expect("config.yaml");
    let out = std::process::Command::new(common::boot::exe())
        .arg("-c")
        .arg(&config)
        .arg("--providers")
        .arg(dir.join("providers.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env("BUSBAR_ADMIN_TOKEN_SHA256", SMOKE_TOKEN_SHA256)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run busbar");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "the refusal exits non-zero:\n{log}");
    assert!(
        log.contains("BUSBAR-9007") && log.contains("busbar-migrate"),
        "the refusal names its cause (BUSBAR-9007 / busbar-migrate):\n{log}"
    );
    assert_eq!(
        std::fs::read(&config).expect("config.yaml"),
        before,
        "a refused upgrade writes nothing"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Standalone `busbar-migrate` migration and authenticated `--restore` rollback:
/// booting `busbar` directly on an unstamped 1.5.5 config refuses with `BUSBAR-9007` naming
/// `busbar-migrate` without modifying disk; `busbar --restore` refuses with `BUSBAR-9102` naming
/// `busbar-migrate --restore`; standalone `busbar-migrate` stamps `config_version: 1` and seals
/// `<config>.1.5.5`, after which `busbar` boots and answers `/healthz`; and standalone
/// `busbar-migrate --restore` restores the original 1.5.5 config byte-for-byte.
#[test]
fn gateway_refuses_legacy_config_and_standalone_migrator_round_trips_it() {
    let dir = workdir("first-boot-restore");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let config = smoke_config_1_5_5(&dir, data, admin);
    let before = std::fs::read(&config).expect("config.yaml before boot");
    let key_file = common::boot::recovery_key();

    let refused_boot = std::process::Command::new(common::boot::exe())
        .arg("-c")
        .arg(&config)
        .env_remove("BUSBAR_PROVIDERS")
        .env("BUSBAR_ADMIN_TOKEN_SHA256", SMOKE_TOKEN_SHA256)
        .env("BUSBAR_MIGRATION_RECOVERY_KEY_FILE", &key_file)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run busbar on unstamped 1.5.5 config");
    let boot_log = format!(
        "{}{}",
        String::from_utf8_lossy(&refused_boot.stdout),
        String::from_utf8_lossy(&refused_boot.stderr)
    );
    assert!(
        !refused_boot.status.success(),
        "unstamped boot must fail:\n{boot_log}"
    );
    assert!(
        boot_log.contains("BUSBAR-9007") && boot_log.contains("busbar-migrate"),
        "unstamped boot must refuse with BUSBAR-9007 naming busbar-migrate:\n{boot_log}"
    );
    assert_eq!(
        std::fs::read(&config).expect("read config.yaml after refused boot"),
        before,
        "refused unstamped boot must not modify config.yaml"
    );

    common::boot::migrate(&config);
    let migrated = std::fs::read_to_string(&config).expect("read migrated config.yaml");
    assert!(
        migrated.contains("config_version"),
        "busbar-migrate must stamp config_version:\n{migrated}"
    );
    assert!(
        dir.join("config.yaml.1.5.5").is_file(),
        "busbar-migrate must keep sealed rollback copy"
    );

    let log = dir.join("gateway.log");
    let out = std::fs::File::create(&log).expect("log file");
    let child = std::process::Command::new(common::boot::exe())
        .arg("-c")
        .arg(&config)
        .env_remove("BUSBAR_PROVIDERS")
        .env("BUSBAR_ADMIN_TOKEN_SHA256", SMOKE_TOKEN_SHA256)
        .env("BUSBAR_MIGRATION_RECOVERY_KEY_FILE", &key_file)
        .stdin(std::process::Stdio::null())
        .stdout(out.try_clone().expect("log handle"))
        .stderr(out)
        .spawn()
        .expect("spawn busbar on migrated config");
    let mut node = common::chat_spend::Gateway {
        child,
        log,
        data,
        admin,
    };
    node.ready()
        .unwrap_or_else(|log| panic!("busbar must boot migrated 1.5.5 config:\n{log}"));
    drop(node);

    let before_restore = std::fs::read(&config).expect("config.yaml before refused restore");
    let refused_restore = std::process::Command::new(common::boot::exe())
        .arg("--restore")
        .arg(&config)
        .env("BUSBAR_MIGRATION_RECOVERY_KEY_FILE", &key_file)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run busbar --restore");
    let restore_log = format!(
        "{}{}",
        String::from_utf8_lossy(&refused_restore.stdout),
        String::from_utf8_lossy(&refused_restore.stderr)
    );
    assert!(
        !refused_restore.status.success(),
        "busbar --restore must refuse and direct operator to busbar-migrate:\n{restore_log}"
    );
    assert!(
        restore_log.contains("BUSBAR-9102") && restore_log.contains("busbar-migrate --restore"),
        "busbar --restore must name BUSBAR-9102 and busbar-migrate --restore:\n{restore_log}"
    );

    assert_eq!(
        std::fs::read(&config).expect("config.yaml after refused restore"),
        before_restore,
        "refused restore must leave the migrated config intact"
    );
    common::boot::run_migrator(&config, &["--restore"], &[])
        .unwrap_or_else(|e| panic!("busbar-migrate --restore must succeed: {e}"));
    assert_eq!(
        std::fs::read(&config).expect("read restored config.yaml"),
        before,
        "busbar-migrate --restore must restore the original 1.5.5 config byte-for-byte"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
