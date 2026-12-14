// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! UD-63 / UD-30: a 1.5.5 launcher names its catalog with `BUSBAR_PROVIDERS` (1.5.5 had no
//! `--providers` flag). An unstamped config on that launcher is migrated, never refused: the refusal
//! (BUSBAR-3015 under `--validate`) is for `--providers` actually given on the command line.

use crate::common;

#[cfg(linked_section_pools)]
mod upgrade {
    use super::common;
    use std::process::Command;

    fn workspace(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "busbar-upgrade-providers-env-{}-{tag}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let golden = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/no_store_1_5_5.yaml");
        std::fs::copy(golden, dir.join("config.yaml")).expect("the 1.5.5 golden config");
        std::fs::write(
            dir.join("catalog.yaml"),
            "mock:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:9\"\n",
        )
        .unwrap();
        dir
    }

    fn validate(dir: &std::path::Path, flag: bool) -> (i32, String, String) {
        let catalog = dir.join("catalog.yaml");
        let mut command = Command::new(common::boot::exe());
        command
            .current_dir(dir)
            .arg("--validate")
            .env("MOCK_KEY", "test-key-value")
            .env(
                "BUSBAR_SIGNING_KEY",
                "0000000000000000000000000000000000000000000000000000000000000001",
            )
            .env("BUSBAR_CONFIG", dir.join("config.yaml"));
        if flag {
            command
                .env_remove("BUSBAR_PROVIDERS")
                .arg("--providers")
                .arg(&catalog);
        } else {
            command.env("BUSBAR_PROVIDERS", &catalog);
        }
        let out = command.output().expect("run busbar");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// The 1.5.5 launcher: catalog by environment, no flag. Migrated via busbar-migrate, not refused.
    #[test]
    fn an_unstamped_config_with_the_providers_env_is_migrated() {
        let dir = workspace("env");
        let _ = common::boot::migrate(&dir.join("config.yaml"));
        let (code, stdout, stderr) = validate(&dir, false);
        assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
        assert!(!stderr.contains("BUSBAR-9007"), "{stderr}");
        assert!(stdout.contains("ok: config valid"), "{stdout}");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// UD-30: a real `--providers` on an unstamped config stays refused.
    #[test]
    fn a_providers_flag_on_an_unstamped_config_stays_refused() {
        let dir = workspace("flag");
        let (code, stdout, stderr) = validate(&dir, true);
        assert_ne!(code, 0, "stdout={stdout} stderr={stderr}");
        assert!(
            stderr.contains("BUSBAR-9007") && stderr.contains("busbar-migrate"),
            "stdout={stdout} stderr={stderr}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
