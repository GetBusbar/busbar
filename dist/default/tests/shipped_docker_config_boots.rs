// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SHIPPED DOCKER CONFIG, on the REAL default binary: `docker/config.yaml` (the file baked into the
//! `getbusbar/busbar` image as /etc/busbar/config.yaml) validates and boots, and `/healthz` answers. It
//! was once shipped with `auth.chain: []`, which 1.6 refuses at load, so a plain `docker run` could not
//! start. Only the listen addresses are changed (free loopback ports); every other line is the file as
//! shipped, so a regression in the file fails here rather than in a user's container.

#![cfg(unix)]

use crate::common::boot;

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

#[test]
fn fix1_every_documented_named_volume_is_seeded_for_the_image_uid() {
    let dockerfile = include_str!("../../../Dockerfile");
    let mut volumes = 0;
    for recipe in dockerfile.lines().filter(|l| l.starts_with('#')) {
        let words: Vec<&str> = recipe.split_whitespace().collect();
        for pair in words.windows(2).filter(|pair| pair[0] == "-v") {
            let (name, path) = pair[1].split_once(':').expect("-v <source>:<path>");
            if name.contains('/') {
                continue; // a bind mount
            }
            volumes += 1;
            let seed = format!(" {path}/.keep");
            assert!(
                dockerfile
                    .lines()
                    .any(|l| l.starts_with("COPY --chown=65532:65532 ") && l.ends_with(&seed)),
                "the named volume `{name}` at {path} first-mounts root-owned"
            );
        }
    }
    assert_eq!(volumes, 2, "the header recipe's named volumes");
}

fn http_get(port: u16, path: &str, token: &str, accept: Option<&str>) -> (u16, String) {
    use std::io::{Read as _, Write as _};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect admin");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n"
    );
    if let Some(a) = accept {
        req.push_str(&format!("Accept: {a}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("write req");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read resp");
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, raw)
}

#[test]
fn shipped_docker_config_omitted_admin_auth_authenticates_and_serves_builtin_metrics() {
    let dir = workdir();
    let (data, admin) = (boot::free_port(), boot::free_port());
    // Strip explicit admin_auth if present so default `[admin-tokens, keys]` is exercised end-to-end.
    let mut config = SHIPPED.replacen(
        "listen: \"0.0.0.0:8080\"",
        &format!("listen: \"127.0.0.1:{data}\"\nadmin_listen: \"127.0.0.1:{admin}\""),
        1,
    );
    config = config
        .lines()
        .filter(|l| !l.trim_start().starts_with("admin_auth:"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(dir.join("config.yaml"), config).unwrap();
    std::fs::write(dir.join("providers.yaml"), PROVIDERS).unwrap();

    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let mut node = boot::Reap(
        command(&dir)
            .env("RUST_LOG", "info")
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("boot docker config"),
    );
    let _dump = boot::DumpOnPanic(&log_path);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = node.0.try_wait().expect("try_wait") {
            panic!("server exited early: {status:?}");
        }
        assert!(Instant::now() < deadline, "admin listener never started");
        let text = std::fs::read_to_string(&log_path).unwrap_or_default();
        if boot::log_shows_data_and_admin_listening(&text) && boot::healthz_answers(data) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let (st, body) = http_get(admin, "/api/v1/admin/whoami", ADMIN_TOKEN, None);
    assert_eq!(st, 200, "default admin_auth must admit operator: {body}");
    assert!(body.contains(r#""scope":"full""#), "{body}");

    let (st_prom, body_prom) = http_get(admin, "/metrics", ADMIN_TOKEN, Some("text/plain"));
    assert_eq!(
        st_prom, 200,
        "built-in /metrics must return 200: {body_prom}"
    );
    assert!(
        body_prom.contains("text/plain; version=0.0.4"),
        "{body_prom}"
    );

    let (st_om, body_om) = http_get(
        admin,
        "/metrics",
        ADMIN_TOKEN,
        Some("application/openmetrics-text"),
    );
    assert_eq!(st_om, 200, "{body_om}");
    assert!(body_om.contains("# EOF"), "{body_om}");

    let (st_json, body_json) = http_get(
        admin,
        "/metrics/hooks",
        ADMIN_TOKEN,
        Some("application/json"),
    );
    assert_eq!(st_json, 200, "{body_json}");
    assert!(body_json.contains(r#""families":"#), "{body_json}");

    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A container started with no mounted config runs the image's own file, so its pool name is an address clients
/// already hold: 1.5.5's image served its one model as the pool `default`, and the image that replaces it must too.
#[test]
fn the_image_default_keeps_the_pool_name_the_1_5_5_image_served() {
    let shipped_1_5_5 = include_str!("../../../ci/upgrade-corpus/1.5.5/docker_default/config.yaml");
    let pools = |text: &str| -> Vec<String> {
        text.lines()
            .skip_while(|line| *line != "pools:")
            .skip(1)
            .take_while(|line| line.starts_with(' ') || line.is_empty())
            .filter_map(|line| line.strip_prefix("  ")?.strip_suffix(':'))
            .filter(|name| !name.starts_with([' ', '#']) && *name != "models")
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(pools(shipped_1_5_5), ["default"], "the 1.5.5 image's pools");
    assert_eq!(
        pools(SHIPPED),
        pools(shipped_1_5_5),
        "a client calling the 1.5.5 image's pool gets model_not_found from this one"
    );
}
