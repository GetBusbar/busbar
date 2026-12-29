// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn fixture_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "busbar-thread-per-core-{}-{}",
        std::process::id(),
        {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            format!(
                "{}-{}-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos()),
                line!(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            )
        }
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn free_port() -> u16 {
    common::boot::free_port()
}

fn write_configs(dir: &Path, data_port: u16, admin_port: u16) {
    std::fs::write(
        dir.join("providers.yaml"),
        "mock:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:9\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"config_version: 1
listen: "127.0.0.1:{data_port}"
listen_insecure_transport: {{accept: [plaintext], reason: "loopback test listener"}}
admin_listen: "127.0.0.1:{admin_port}"
admin_listen_insecure_transport: {{accept: [plaintext], reason: "loopback test listener"}}
store: {{module: memory}}
admin_require_mtls: false
log: debug
auth:
  chain: [anonymous]
  role_bindings:
    anonymous:
      "*": {{ allowed_pools: ["*"] }}
providers:
  mock:
    api_key: {{ env: MOCK_KEY }}
pools:
  models:
    test-model:
      provider: mock
"#
        ),
    )
    .unwrap();
}

#[test]
fn thread_per_core_boots_and_serves_healthz() {
    let dir = fixture_dir();
    let data_port = free_port();
    let admin_port = free_port();
    write_configs(&dir, data_port, admin_port);

    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();

    let mut child = common::boot::Reap(
        Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .env_remove("BUSBAR_PROVIDERS")
            .env("MOCK_KEY", "x")
            .arg("--log")
            .arg("debug")
            .stdout(log)
            .stderr(log_err)
            .spawn()
            .expect("spawn busbar"),
    );

    let booted = wait_for(Duration::from_secs(30), || {
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!(
                "busbar exited before listening (status {status:?}); log:\n{}",
                read_to_string(&log_path)
            );
        }
        read_to_string(&log_path).contains("busbar listening")
    });
    assert!(
        booted,
        "busbar did not reach 'listening' within 30s; log:\n{}",
        read_to_string(&log_path)
    );

    assert!(
        read_to_string(&log_path).contains("thread-per-core data plane"),
        "expected the thread-per-core boot log; log:\n{}",
        read_to_string(&log_path)
    );

    let status_line = wait_for_healthz(data_port, Duration::from_secs(10));
    assert!(
        status_line.starts_with("HTTP/1.1 200"),
        "GET /healthz over a per-core listener did not return 200 (got {status_line:?}); log:\n{}",
        read_to_string(&log_path)
    );

    let pid = child.id().to_string();
    let killed = Command::new("kill")
        .arg("-TERM")
        .arg(&pid)
        .status()
        .expect("send SIGTERM")
        .success();
    assert!(killed, "kill -TERM {pid} failed");

    let exited = wait_for(Duration::from_secs(15), || {
        child.try_wait().expect("try_wait").is_some()
    });
    if !exited {
        let _ = child.kill();
        let _ = child.wait();
        panic!(
            "thread-per-core busbar did not drain within 15s of SIGTERM; log:\n{}",
            read_to_string(&log_path)
        );
    }
    let status = child.wait().expect("reap the exited busbar");
    assert!(
        status.success(),
        "SIGTERM must finish a successful drain, not a crash or signal exit ({status}); log:\n{}",
        read_to_string(&log_path)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn wait_for_healthz(port: u16, budget: Duration) -> String {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if let Some(line) = try_healthz(port) {
            return line;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    try_healthz(port).unwrap_or_default()
}

fn try_healthz(port: u16) -> Option<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .ok()?;
    let mut buf = String::new();
    stream.read_to_string(&mut buf).ok()?;
    buf.lines().next().map(|l| l.to_string())
}

fn wait_for(budget: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    cond()
}

fn read_to_string(path: &Path) -> String {
    let mut s = String::new();
    if let Ok(mut f) = std::fs::File::open(path) {
        let _ = f.read_to_string(&mut s);
    }
    s
}
