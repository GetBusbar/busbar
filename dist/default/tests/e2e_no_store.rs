// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! UD-09 through the real binary (RULES D12, G: "config is literal, no store named = no store"). A
//! stamped config that names no `store:` validates and boots with no store, and `/healthz` answers;
//! a feature that keeps durable records is refused by name, and `--validate` and the boot say the
//! same refusal (the UD-66 lesson: a pre-boot check never disagrees with the boot).

#![cfg(unix)]

use crate::common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn fixture_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-e2e-no-store-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

fn write_config(dir: &Path, data: u16, chain: &str) {
    let admin = common::boot::free_port();
    std::fs::write(dir.join("providers.yaml"), "").unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "config_version: 1\nlisten: \"127.0.0.1:{data}\"\nadmin_listen: \"127.0.0.1:{admin}\"\nproviders: {{}}\nauth:\n  chain: [{chain}]\n"
        ),
    )
    .unwrap();
}

fn command(dir: &Path) -> Command {
    let mut command = Command::new(common::boot::exe());
    command
        .current_dir(dir)
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS");
    command
}

fn validate(dir: &Path) -> (i32, String) {
    let out = command(dir)
        .arg("--validate")
        .output()
        .expect("run busbar --validate");
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn boot(dir: &Path) -> (common::boot::Reap, PathBuf) {
    let log = dir.join("out.log");
    let file = std::fs::File::create(&log).unwrap();
    let child = command(dir)
        .stdin(Stdio::null())
        .stdout(file.try_clone().unwrap())
        .stderr(file)
        .spawn()
        .expect("spawn busbar");
    (common::boot::Reap(child), log)
}

#[test]
fn a_config_that_names_no_store_validates_boots_and_answers_healthz() {
    let dir = fixture_dir("boots");
    let data = common::boot::free_port();
    write_config(&dir, data, "anonymous");

    let (code, said) = validate(&dir);
    assert_eq!(
        code, 0,
        "no store named is no store, never a refusal: {said}"
    );
    assert!(said.contains("ok: config valid"), "{said}");

    let (mut node, log) = boot(&dir);
    let _dump = common::boot::DumpOnPanic(&log);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = node.try_wait().expect("try_wait") {
            panic!("the store-less node exited ({status:?}) before /healthz answered");
        }
        if common::boot::healthz_answers(data) {
            break;
        }
        assert!(Instant::now() < deadline, "/healthz never answered");
        std::thread::sleep(Duration::from_millis(20));
    }
    let listed = command(&dir)
        .arg("--list-plugins")
        .output()
        .expect("run busbar --list-plugins");
    let listed = format!(
        "{}{}",
        String::from_utf8_lossy(&listed.stdout),
        String::from_utf8_lossy(&listed.stderr)
    );
    assert!(
        !listed.contains("store.module"),
        "no store instance is listed for a config that names none: {listed}"
    );
    let said = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !said.contains("store: in-memory"),
        "no hidden in-memory store is opened for a config that names none: {said}"
    );
    // SEC-REVIEW-P2: a seat verify with no trust book approves every configured member; a
    // store-less node binds its trust record to its process table and never serves without one.
    assert!(
        !said.contains("no durable trust decision record is attached"),
        "a store-less node serves with a trust book: {said}"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn keys_without_a_store_are_refused_by_name_alike_at_validate_and_boot() {
    let dir = fixture_dir("keys");
    let data = common::boot::free_port();
    write_config(&dir, data, "keys");

    let (code, said) = validate(&dir);
    assert_ne!(code, 0, "admin-minted keys need a store: {said}");
    assert!(
        said.contains("auth.chain") && said.contains("store:"),
        "--validate names auth.chain and store: {said}"
    );

    let (mut node, log) = boot(&dir);
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = node.try_wait().expect("try_wait") {
            break status;
        }
        assert!(
            !common::boot::healthz_answers(data),
            "a store-less config with keys must not serve: {}",
            std::fs::read_to_string(&log).unwrap_or_default()
        );
        assert!(
            Instant::now() < deadline,
            "the boot neither served nor refused"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let said = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(!status.success(), "the boot refuses: {said}");
    assert!(
        said.contains("auth.chain") && said.contains("store:"),
        "the boot names auth.chain and store: as --validate does: {said}"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}
