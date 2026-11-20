// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SECRET-ENVREF (NEEDS 653, 727, 787): a plain 1.5.5 provider credential `api_key: { env: VAR }`, referenced by
//! a plane's block, validates (`--validate`) and boots with no `secrets:` block: the built-in env secret instance
//! needs no configuration, and it is open before any plane-block reference resolves, on both paths. An unset
//! variable and a secret module no image admits are still refused, each with its own clear code, never with
//! "no secret instance is open yet".

#![cfg(unix)]
#![cfg(linked_section_decisions)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// The SHA-256 of the operator token "secret-envref-admin": the config carries the digest, never the token.
const ADMIN_TOKEN_SHA256: &str = "62c9af0689622c6e6cff00a417e735f2e891c29bf3c08a73b8b22d6f4a357ae0";
const KEY_VAR: &str = "BUSBAR_SECRET_ENVREF_PROVIDER_KEY";
const UNSET_VAR: &str = "BUSBAR_SECRET_ENVREF_NEVER_SET";
const NOT_OPEN: &str = "no secret instance is open yet";

fn fixture_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "busbar-secret-envref-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A live loopback upstream answering every request 200, so the decisions lane is usable and `/healthz` judges
/// the boot, not an unreachable far end (a dead upstream is correctly "no usable lanes").
fn far_end() -> u16 {
    const ANSWER: &str = "{\"request_id\":\"req_envref\",\"usage\":{\"units\":1},\"answers\":{}}";
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the far end");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            std::thread::spawn(move || {
                if common::upstream::read_request(&mut conn).is_some() {
                    use std::io::Write as _;
                    let _ = write!(
                        conn,
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{ANSWER}",
                        ANSWER.len()
                    );
                }
            });
        }
    });
    port
}

/// The 1.5.5 shape: the entry in `providers.yaml`, its credential in `config.yaml` as `api_key: <api_key>`, and
/// the decisions plane's model naming the entry. No `secrets:` block.
fn write_configs(dir: &Path, api_key: &str, data: u16, admin: u16, decisions: u16) {
    std::fs::write(
        dir.join("providers.yaml"),
        format!(
            "typesafe:\n  protocol: jev\n  base_url: \"http://127.0.0.1:{}\"\n",
            far_end()
        ),
    )
    .unwrap();
    let signing_key = Command::new(common::boot::exe())
        .arg("--generate-signing-key")
        .output()
        .expect("generate a signing key");
    assert!(signing_key.status.success(), "--generate-signing-key");
    std::fs::write(dir.join("signing.key"), &signing_key.stdout).unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"listen: "127.0.0.1:{data}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test listener" }}
admin_listen: "127.0.0.1:{admin}"
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test listener" }}
store: {{module: memory}}
admin_require_mtls: false
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{ADMIN_TOKEN_SHA256}" }}
auth:
  chain:
    - keys
  signing_key: {{ file: "{signing}" }}
  admin_auth:
    - admin-tokens
providers:
  typesafe:
    api_key: {api_key}
models: {{}}
decisions:
  ingress: {{ listen: "127.0.0.1:{decisions}" }}
  insecure_transport: {{ accept: plaintext, reason: "loopback test upstream" }}
  # This date is the release of this synthetic fixture, not a provider model.
  catalog:
    jev-1:
      description: "Busbar secret env reference test fixture (not a provider model)"
      release_date: "2026-11-09"
  models:
    jev-1:
      provider: typesafe
  rate_card:
    jev-1: {{ units: {{ decision: 1, request: 1, input_tokens: 0, output_tokens: 0 }} }}
"#,
            signing = dir.join("signing.key").display()
        ),
    )
    .unwrap();
}

fn busbar(dir: &Path) -> Command {
    let mut command = Command::new(common::boot::exe());
    command
        .current_dir(dir)
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env_remove(UNSET_VAR)
        .env(KEY_VAR, "secret-envref-provider-key");
    command
}

fn validate(dir: &Path) -> (i32, String, String) {
    let out = busbar(dir)
        .arg("--validate")
        .output()
        .expect("run busbar --validate");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Boot the node with `config.yaml` and wait until it has booted (its log records the data listener bound, the
/// boot's last step, and the listener answers `/livez` 200) or it exits. Lane health (`/healthz`) is not this
/// file's subject: it judges the upstream lanes, not whether boot resolved the credential. `Ok(log)` when it
/// booted (the node is stopped again), `Err((exit code, log))` when it exited first.
fn boot(dir: &Path, data: u16) -> Result<String, (Option<i32>, String)> {
    let listening = format!("busbar listening listen=127.0.0.1:{data}");
    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let mut child = common::boot::Reap(
        busbar(dir)
            .stdout(log)
            .stderr(log_err)
            .spawn()
            .expect("spawn busbar"),
    );
    let read = || std::fs::read_to_string(&log_path).unwrap_or_default();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return Err((status.code(), read()));
        }
        let livez = said(data, "/livez");
        let log = read();
        if log.contains(&listening)
            && livez
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                == Some("200")
        {
            return Ok(log);
        }
        assert!(
            Instant::now() < deadline,
            "busbar neither answered /livez nor exited in 30s; /livez said {livez:?}; log:\n{}",
            read()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The data listener's whole answer to `GET <path>` (status line, headers and body).
fn said(port: u16, path: &str) -> String {
    use std::io::{Read, Write};
    let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
        return "no connection".to_owned();
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    if write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .is_err()
    {
        return "write failed".to_owned();
    }
    let mut buf = String::new();
    let _ = s.read_to_string(&mut buf);
    buf
}

fn ports() -> (u16, u16, u16) {
    (
        common::boot::free_port(),
        common::boot::free_port(),
        common::boot::free_port(),
    )
}

#[test]
fn a_plane_providers_env_credential_validates_and_boots_with_no_secrets_block() {
    let dir = fixture_dir("set");
    let (data, admin, decisions) = ports();
    write_configs(
        &dir,
        &format!("{{ env: {KEY_VAR} }}"),
        data,
        admin,
        decisions,
    );

    let (code, stdout, stderr) = validate(&dir);
    assert!(
        !stderr.contains(NOT_OPEN),
        "--validate opens the built-in env secret instance before a plane-block reference resolves: {stderr}"
    );
    assert_eq!(
        code, 0,
        "a provider `api_key: {{ env: VAR }}` with VAR set validates: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("ok: config valid"), "got {stdout}");

    let booted = boot(&dir, data);
    let _ = std::fs::remove_dir_all(&dir);
    match booted {
        Ok(log) => assert!(
            !log.contains(NOT_OPEN),
            "boot opens the built-in env secret instance before a plane-block reference resolves:\n{log}"
        ),
        Err((code, log)) => panic!(
            "the config --validate accepted boots and serves; it exited ({code:?}) instead:\n{log}"
        ),
    }
}

#[test]
fn an_unset_env_credential_is_refused_by_its_own_code_on_validate_and_boot() {
    let dir = fixture_dir("unset");
    let (data, admin, decisions) = ports();
    write_configs(
        &dir,
        &format!("{{ env: {UNSET_VAR} }}"),
        data,
        admin,
        decisions,
    );

    let (code, stdout, stderr) = validate(&dir);
    assert_eq!(
        code, 1,
        "an `{{ env: VAR }}` naming an unset variable fails --validate: {stdout}"
    );
    assert!(
        !stderr.contains(NOT_OPEN),
        "the refusal is the unset variable's, not an unopened instance's: {stderr}"
    );
    assert!(
        stderr.contains("BUSBAR-3015"),
        "the refusal carries its code: {stderr}"
    );
    assert!(
        stderr.contains("providers.typesafe.api_key") && stderr.contains(UNSET_VAR),
        "the refusal names the field and the variable: {stderr}"
    );

    let booted = boot(&dir, data);
    let _ = std::fs::remove_dir_all(&dir);
    match booted {
        Ok(log) => panic!("a credential that does not resolve must not serve; it booted:\n{log}"),
        Err((code, log)) => {
            assert_ne!(code, Some(0), "the boot refusal exits non-zero:\n{log}");
            assert!(
                !log.contains(NOT_OPEN),
                "the boot refusal is the unset variable's, not an unopened instance's:\n{log}"
            );
            assert!(
                log.contains("BUSBAR-8020"),
                "boot refuses a provider credential only a plane block uses under BUSBAR-8020, \
                 as it refuses a root model's (docs/configuration.md api_key):\n{log}"
            );
            assert!(
                log.contains("provider 'typesafe' api_key"),
                "the boot refusal names the provider:\n{log}"
            );
        }
    }
}

#[test]
fn a_credential_from_a_secret_module_no_image_admits_is_still_refused() {
    let dir = fixture_dir("unadmitted");
    let (data, admin, decisions) = ports();
    write_configs(
        &dir,
        "{ module: secret-not-admitted, settings: { name: k } }",
        data,
        admin,
        decisions,
    );
    let (code, stdout, stderr) = validate(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        code, 1,
        "a reference to a secret module no image admits fails --validate: {stdout}"
    );
    assert!(
        stderr.contains("BUSBAR-") && stderr.contains("secret-not-admitted"),
        "the refusal carries its code and names the module: {stderr}"
    );
}
