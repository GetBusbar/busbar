// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! UD-36 / UD-64: a 1.5.5 setup that used an exporter 1.5.5 linked in (`prometheus`, `otlp`,
//! `request-log-webhook`, `request-log-file`) meets the default build, which links none of them
//! (former built-ins are separately installed plugins). The upgrade carries it, never refuses it:
//! each instance is kept as written, accepted as `uninstalled` naming the plugin to install, and
//! the configuration is valid (upgrade-1-6 job 70588: five capture cells never booted on
//! BUSBAR-3131 "unknown exporter").

use crate::common;

#[cfg(linked_section_pools)]
mod upgrade {
    use super::common;
    use std::process::Command;

    const INSTANCES: [&str; 4] = ["metrics", "traces", "req-log", "req-file"];

    fn workspace() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "busbar-upgrade-former-exporters-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let golden = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/upgrade_1_5_5/former_exporters.yaml");
        std::fs::copy(golden, dir.join("config.yaml")).expect("the 1.5.5 config");
        std::fs::write(
            dir.join("catalog.yaml"),
            "mock:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:9\"\n",
        )
        .unwrap();
        dir
    }

    #[test]
    fn a_1_5_5_setup_with_former_builtin_exporters_is_carried_not_refused() {
        let dir = workspace();
        let report = common::boot::migrate(&dir.join("config.yaml"));
        let out = Command::new(common::boot::exe())
            .current_dir(&dir)
            .arg("--validate")
            .env("MOCK_KEY", "test-key-value")
            .env("BUSBAR_ADMIN_TOKEN", "former-exporters-operator-token")
            .env(
                "BUSBAR_SIGNING_KEY",
                "0000000000000000000000000000000000000000000000000000000000000001",
            )
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .arg("--providers")
            .arg(dir.join("catalog.yaml"))
            .output()
            .expect("run busbar");
        let code = out.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
        assert!(
            !stdout.contains("BUSBAR-3131") && !stderr.contains("BUSBAR-3131"),
            "a former built-in exporter is not refused: stdout={stdout} stderr={stderr}"
        );
        assert!(stdout.contains("ok: config valid"), "{stdout}");
        let said = format!("{}\n{stdout}\n{stderr}", report.join("\n"));
        for instance in INSTANCES {
            assert!(
                said.contains(&format!("export.{instance}.uninstalled")),
                "export.{instance}: the upgrade names the acceptance it writes: {said}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
