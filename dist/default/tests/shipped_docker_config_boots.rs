// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SHIPPED DOCKER CONFIG, on the REAL default binary: `docker/config.yaml` (the file baked into the
//! `getbusbar/busbar` image as /etc/busbar/config.yaml) validates and boots, and `/healthz` answers. It
//! was once shipped with `auth.chain: []`, which 1.6 refuses at load, so a plain `docker run` could not
//! start. Only the listen addresses are changed (free loopback ports); every other line is the file as
//! shipped, so a regression in the file fails here rather than in a user's container.

#![cfg(unix)]

#[path = "common/boot.rs"]
mod boot;

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

const SHIPPED: &str = include_str!("../../../docker/config.yaml");
const PROVIDERS: &str = include_str!("../../../providers.yaml");
const ADMIN_TOKEN: &str = "shipped-docker-config-operator-token";

fn workdir() -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = std::env::temp_dir().join(format!(
        "shipped-docker-config-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn command(dir: &std::path::Path) -> Command {
    let mut command = Command::new(boot::exe());
    command
        .current_dir(dir)
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env("ANTHROPIC_KEY", "x")
        .env(
            "BUSBAR_ADMIN_TOKEN_SHA256",
            busbar_contract::redacted::sha256_hex(ADMIN_TOKEN.as_bytes()),
        );
    command
}

#[test]
fn the_shipped_docker_config_validates_and_boots_and_healthz_answers() {
    let dir = workdir();
    let (data, admin) = (boot::free_port(), boot::free_port());
    let listen = "listen: \"0.0.0.0:8080\"";
    assert!(
        SHIPPED.contains(listen),
        "the docker config's listen line moved"
    );
    let config = SHIPPED.replacen(
        listen,
        &format!("listen: \"127.0.0.1:{data}\"\nadmin_listen: \"127.0.0.1:{admin}\""),
        1,
    );
    std::fs::write(dir.join("config.yaml"), config).unwrap();
    std::fs::write(dir.join("providers.yaml"), PROVIDERS).unwrap();

    let validated = command(&dir)
        .args(["--validate", "--config"])
        .arg(dir.join("config.yaml"))
        .output()
        .expect("run --validate");
    assert!(
        validated.status.success(),
        "the shipped docker config validates; stderr:\n{}",
        String::from_utf8_lossy(&validated.stderr)
    );

    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let mut node = boot::Reap(
        command(&dir)
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("boot the shipped docker config"),
    );
    let _dump = boot::DumpOnPanic(&log_path);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = node.0.try_wait().expect("try_wait") {
            panic!(
                "the shipped docker config's server exited ({status:?}); log:\n{}",
                std::fs::read_to_string(dir.join("out.log")).unwrap_or_default()
            );
        }
        assert!(Instant::now() < deadline, "/healthz never answered");
        if boot::healthz_answers(data) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}
