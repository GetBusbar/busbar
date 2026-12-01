// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![cfg(linked_section_tools)]

use crate::common;

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn fixture_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "busbar-open-front-door-{}-{tag}-{}",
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

const PLANE_SECTION: &str = include_str!("fixtures/front_door_plane_section.yaml");

fn plane_section(data_port: u16, admin_port: u16) -> String {
    PLANE_SECTION
        .replace("{data_port}", &data_port.to_string())
        .replace("{admin_port}", &admin_port.to_string())
}

fn write_config(dir: &Path, data_port: u16, admin_port: u16, auth_block: &str) -> PathBuf {
    write_config_with(dir, data_port, admin_port, auth_block, true)
}

/// The deployment, with or without the MCP plane's section: auth is plane-agnostic, so what the
/// chain does must not depend on it.
fn write_config_with(
    dir: &Path,
    data_port: u16,
    admin_port: u16,
    auth_block: &str,
    with_plane: bool,
) -> PathBuf {
    std::fs::write(dir.join("providers.yaml"), "{}\n").unwrap();
    // An `auth:` block with no `chain:` is refused only in a 1.6 document: in a 1.5.5 (unstamped)
    // one the upgrade opens the 1.5.5 empty chain as 1.5.5 ran it (designer 2A, YAML-3.0-MOVE r3:
    // MATCH), and the tools section is 1.6's alone. So that document is stamped, and writes no root
    // `models:` (1.5.5's place for them; 1.6 holds them in the llm plane's `pools:` block).
    let stamped = auth_block == AUTH_OPEN;
    let catalog = match (cfg!(linked_section_pools), stamped) {
        (false, _) => "",
        (true, false) => "providers: {}\nmodels: {}\n",
        (true, true) => "providers: {}\n",
    };
    let stamp = if stamped { "config_version: 1\n" } else { "" };
    let path = dir.join("config.yaml");
    std::fs::write(
        &path,
        format!(
            r#"{stamp}listen: "127.0.0.1:{data_port}"
admin_listen: "127.0.0.1:{admin_port}"
store: {{module: memory}}
{catalog}pools: {{}}
{auth_block}
{section}"#,
            section = if with_plane {
                plane_section(data_port, admin_port)
            } else {
                String::new()
            },
        ),
    )
    .unwrap();
    path
}

// No `auth.chain` at all; the admin API takes the closed default chain (1.6 refuses
// `admin_auth: []`, ADMIN-API-1.6-ONE-MODEL §8.1.1).
const AUTH_OPEN: &str = "auth: {}\n";

// The key mint path is the operator credential with its 1.6 settings: the SHA-256 of the
// `BUSBAR_ADMIN_TOKEN` the process is given.
const AUTH_CLOSED: &str = r#"identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: { sha256: d321b271cf1b9bdf54eb40c5011b7168a5e8ccb42cb18a60bbc0697fed3e6d84 }
auth:
  chain: [keys]
  signing_key: { env: BUSBAR_SIGNING_KEY }
"#;

fn busbar(cfg: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(common::boot::exe());
    c.args(args)
        .env("BUSBAR_CONFIG", cfg)
        .env_remove("BUSBAR_PROVIDERS")
        .env("BUSBAR_ADMIN_TOKEN", "front-door-test-admin-token")
        .env(
            "BUSBAR_SIGNING_KEY",
            "0000000000000000000000000000000000000000000000000000000000000001",
        );
    c
}

fn assert_names_both_keys(where_: &str, text: &str) {
    // Auth is plane-agnostic (ANON-PLANES): the refusal is the chain's, the same for every plane;
    // no plane has a refusal of its own (BUSBAR-3116 is retired).
    assert!(
        text.contains("auth.chain"),
        "{where_} must name the `auth.chain` key; got:\n{text}"
    );
    assert!(
        !text.contains("BUSBAR-3116"),
        "{where_} is no plane-specific refusal; got:\n{text}"
    );
}

/// `--validate` says the same of an empty chain whether the MCP plane is configured or not: the
/// plane changes nothing about auth (empty-chain behaviour identical across planes).
#[test]
fn a_front_door_config_with_no_auth_chain_validates_exactly_as_without_the_plane() {
    let run = |with_plane: bool| {
        let dir = fixture_dir(if with_plane {
            "validate-plane"
        } else {
            "validate-none"
        });
        let cfg = write_config_with(&dir, free_port(), free_port(), AUTH_OPEN, with_plane);
        let out = busbar(&cfg, &["--validate"]).output().expect("run busbar");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code(), text.contains("auth.chain"), text)
    };
    let (code, chain, text) = run(true);
    let (bare_code, bare_chain, bare_text) = run(false);
    assert_eq!(
        (code, chain),
        (bare_code, bare_chain),
        "an empty chain is judged the same with and without the plane:\nwith:\n{text}\nwithout:\n{bare_text}"
    );
    assert!(
        !text.contains("BUSBAR-3116"),
        "no plane-specific refusal:\n{text}"
    );
}

#[test]
fn a_front_door_config_with_no_auth_chain_does_not_boot() {
    let dir = fixture_dir("boot");
    let cfg = write_config(&dir, free_port(), free_port(), AUTH_OPEN);

    let mut child = busbar(&cfg, &[])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn busbar");

    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        match child.try_wait().expect("try_wait") {
            Some(s) => break s,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let mut seen = String::new();
                if let Some(mut o) = child.stdout.take() {
                    let _ = o.read_to_string(&mut seen);
                }
                if let Some(mut e) = child.stderr.take() {
                    let _ = e.read_to_string(&mut seen);
                }
                let cfg_text = std::fs::read_to_string(&cfg).unwrap_or_default();
                panic!(
                    "busbar did not exit within 120s with the door configured and an empty \
                     auth.chain.\n\
                     If the output below carries the refusal, the guard fired and this test's \
                     wait is wrong; if it does not, the plane is being served anonymously.\n\
                     ── what busbar said ──\n{seen}\n── the config it was given ──\n{cfg_text}"
                );
            }
            None => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    let mut text = String::new();
    if let Some(mut o) = child.stdout.take() {
        let _ = o.read_to_string(&mut text);
    }
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut text);
    }
    assert_ne!(status.code(), Some(0), "boot exited 0:\n{text}");
    assert_names_both_keys("the boot refusal", &text);
}

#[test]
fn the_control_a_front_door_config_with_a_closed_chain_still_boots() {
    let dir = fixture_dir("control");
    let data_port = free_port();
    let cfg = write_config(&dir, data_port, free_port(), AUTH_CLOSED);

    let out = busbar(&cfg, &["--validate"]).output().expect("run busbar");
    assert_eq!(
        out.status.code(),
        Some(0),
        "the control config did not validate:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let mut child = busbar(&cfg, &[])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn busbar");
    let addr = format!("127.0.0.1:{data_port}");
    let deadline = Instant::now() + Duration::from_secs(60);
    let listening = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let mut text = String::new();
            if let Some(mut o) = child.stdout.take() {
                let _ = o.read_to_string(&mut text);
            }
            if let Some(mut e) = child.stderr.take() {
                let _ = e.read_to_string(&mut text);
            }
            panic!("the control busbar exited ({status}) instead of listening:\n{text}");
        }
        if std::net::TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_millis(500))
            .is_ok()
        {
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        listening,
        "the door with `chain: [keys]` must still boot and listen on {addr}; a guard that refuses \
         every such config is vacuous in the other direction"
    );
}
