// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The engine binary dials a gRPC-only A2A agent through the separately installed transport-grpc image (owner
//! ruling: former built-ins are separate plugins). The A2A plane's gRPC leg names the protocol word `grpc`
//! (T_PROTOCOL), and core carries it only on the carrier whose assigned transport declares that word. Its build names
//! transport-grpc as the supplier of the framed-messages carrier (`[package.metadata.busbar.installed-carriers]`), as
//! the default distribution does; without the row the boot line reads `framed-messages=none`, the exchange is
//! uncarried, and its failures trip the member breaker, which then sheds the JSON-RPC and HTTP+JSON calls to the same
//! agent 503 too. Asked of the built binary itself: `busbar --list-plugins` prints which image carries each outbound
//! carrier.

use std::process::Command;

#[test]
fn the_engine_names_transport_grpc_as_its_framed_messages_carrier() {
    let dir = std::env::temp_dir().join(format!(
        "busbar-framed-messages-carrier-{}",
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
    let stdout = String::from_utf8_lossy(&out.stdout);
    let messages = stdout
        .lines()
        .find(|line| line.trim_start().starts_with("framed-messages"))
        .unwrap_or_else(|| panic!("no framed-messages carrier line:\n{stdout}"));
    assert!(
        messages
            .trim_end()
            .ends_with("busbar-transport-grpc (when installed)"),
        "the framed-messages carrier has no installed supplier: {messages:?}\n{stdout}"
    );
}
