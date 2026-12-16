// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! UPG-FIXTURE-CASES (audit P2-C3). Fixtures of this suite were rewritten from the 1.5.5 shape to
//! the 1.6 shape after 1.6 refused them: the rewrite hid a refusal of a document an operator really
//! holds. Each case below boots the ORIGINAL 1.5.5 document, as the fixture first stated it (no
//! `config_version`), through the first boot's upgrade and serves from it. A refusal is a product
//! fault, fixed in `busbar-migrate`, never in the fixture. (1.5.5 had no MCP plane, so no `mcp:` or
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
        "the first boot stamped the migrated smoke document:\n{migrated}"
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

/// ARC-5 first-boot migration and authenticated `--restore` directly through `/busbar`:
/// an unstamped 1.5.5 config boots, writes `config_version: 1` and sealed `<config>.1.5.5`,
/// answers `/healthz`, and `busbar --restore <config>` restores the original byte-for-byte.
#[test]
fn first_boot_migrates_unstamped_config_and_restore_rolls_it_back() {
    let dir = workdir("first-boot-restore");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let config = smoke_config_1_5_5(&dir, data, admin);
    let before = std::fs::read(&config).expect("config.yaml before boot");
    let key_file = common::boot::recovery_key();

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
        .expect("spawn busbar on unstamped 1.5.5 config");
    let mut node = common::chat_spend::Gateway {
        child,
        log,
        data,
        admin,
    };
    node.ready()
        .unwrap_or_else(|log| panic!("first boot must migrate unstamped 1.5.5 config:\n{log}"));
    let migrated = std::fs::read_to_string(&config).expect("read migrated config.yaml");
    assert!(
        migrated.contains("config_version"),
        "first boot must stamp config_version:\n{migrated}"
    );
    assert!(
        dir.join("config.yaml.1.5.5").is_file(),
        "first boot must keep sealed rollback copy"
    );
    drop(node);

    let restored = std::process::Command::new(common::boot::exe())
        .arg("--restore")
        .arg(&config)
        .env("BUSBAR_MIGRATION_RECOVERY_KEY_FILE", &key_file)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run busbar --restore");
    let restore_out = String::from_utf8_lossy(&restored.stdout);
    let restore_err = String::from_utf8_lossy(&restored.stderr);
    assert!(
        restored.status.success(),
        "busbar --restore must succeed: stdout={restore_out} stderr={restore_err}"
    );
    assert!(
        restore_out.contains("restored"),
        "expected restored confirmation: {restore_out}"
    );
    assert_eq!(
        std::fs::read(&config).expect("read restored config.yaml"),
        before,
        "busbar --restore must restore the original 1.5.5 config byte-for-byte"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
