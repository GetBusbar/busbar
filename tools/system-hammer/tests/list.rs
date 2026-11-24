// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#[test]
fn list_reports_unparseable_suites_yaml() {
    let d = std::env::temp_dir().join(format!("hammer-list-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("suites.yaml"), "default: [a, b\n").unwrap();
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_busbar-system-hammer"))
        .args(["--list", "--scenarios"])
        .arg(&d)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&d);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("suites.yaml"));
}

#[test]
fn list_reports_a_valid_suite_and_its_scenario() {
    let root = std::env::temp_dir().join(format!("hammer-list-valid-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("suites.yaml"), "default: [tiny]\n").unwrap();
    std::fs::write(
        root.join("tiny.yaml"),
        "name: tiny\ngroup: fixture\ndescription: local fixture\nconfig: ''\n",
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_busbar-system-hammer"))
        .args(["--list", "--scenarios"])
        .arg(&root)
        .output()
        .unwrap();
    std::fs::remove_dir_all(root).unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let listed = String::from_utf8_lossy(&out.stdout);
    assert!(listed.contains("suite default: tiny"));
    assert!(listed.contains("[fixture] local fixture"));
}
