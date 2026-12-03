// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The engine binary dials WebSocket upstreams through the separately installed transport-ws image
//! (owner ruling: former built-ins are separate plugins). Its build names that image as the supplier of the
//! framed-duplex carrier (`[package.metadata.busbar.installed-carriers]`), as the default distribution
//! does; without the row the carrier has no supplier even with transport-ws installed, the boot line reads
//! `framed-duplex=none` and every WebSocket upstream is refused 503 after 0 attempts. Asked of the built
//! binary itself: `busbar --list-plugins` prints which image carries each outbound carrier.

use std::process::Command;

#[test]
fn the_engine_names_transport_ws_as_its_framed_duplex_carrier() {
    let dir =
        std::env::temp_dir().join(format!("busbar-installed-carriers-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = Command::new(env!("CARGO_BIN_EXE_busbar"))
        .arg("--list-plugins")
        .arg("--config")
        .arg(dir.join("absent-config.yaml"))
        .current_dir(&dir)
        .env_remove("BUSBAR_CONFIG")
        .output()
        .expect("run busbar --list-plugins");
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let duplex = stdout
        .lines()
        .find(|line| line.trim_start().starts_with("framed-duplex"))
        .unwrap_or_else(|| panic!("no framed-duplex carrier line:\n{stdout}"));
    assert!(
        duplex
            .trim_end()
            .ends_with("busbar-transport-ws (when installed)"),
        "the framed-duplex carrier has no installed supplier: {duplex:?}\n{stdout}"
    );
}

#[test]
fn the_engine_names_transport_webrtc_as_its_rtc_carrier() {
    let dir = std::env::temp_dir().join(format!(
        "busbar-installed-carriers-rtc-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = Command::new(env!("CARGO_BIN_EXE_busbar"))
        .arg("--list-plugins")
        .arg("--config")
        .arg(dir.join("absent-config.yaml"))
        .current_dir(&dir)
        .env_remove("BUSBAR_CONFIG")
        .output()
        .expect("run busbar --list-plugins");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "busbar --list-plugins failed: {:?}",
        out.status
    );
    let stdout = String::from_utf8(out.stdout).expect("UTF-8 carrier listing");
    assert!(
        stdout.lines().any(|line| line.split_whitespace().eq([
            "rtc",
            "busbar-transport-webrtc",
            "(when",
            "installed)"
        ])),
        "missing installed RTC carrier in the core binary listing:\n{stdout}"
    );
}
