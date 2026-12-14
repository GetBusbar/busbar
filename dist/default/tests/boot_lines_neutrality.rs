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
        "busbar-boot-lines-neutrality-{}-{}",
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

enum Listener<'a> {
    Plaintext,
    Tls { cert_env: &'a str, key_env: &'a str },
}

fn write_configs(dir: &Path, data_port: u16, admin_port: u16, listener: Listener<'_>) {
    // TLS and a plaintext acceptance are mutually exclusive (BUSBAR-3172).
    let listener_security = match listener {
        Listener::Plaintext => {
            "listen_insecure_transport: {accept: [plaintext], reason: \"loopback test listener\"}\n"
                .to_string()
        }
        Listener::Tls { cert_env, key_env } => {
            format!("tls:\n  cert: {{env: {cert_env}}}\n  key: {{env: {key_env}}}\n")
        }
    };
    std::fs::write(
        dir.join("providers.yaml"),
        "mock:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:9\"\n",
    )
    .unwrap();

    let key_hex = Command::new(common::boot::exe())
        .arg("--generate-signing-key")
        .output()
        .expect("run --generate-signing-key");
    assert!(key_hex.status.success(), "generate-signing-key failed");
    std::fs::write(dir.join("signing.key"), &key_hex.stdout).unwrap();

    let admin_digest = busbar_contract::redacted::sha256_hex(b"boot-lines-test-admin-token");
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"config_version: 1
listen: "127.0.0.1:{data_port}"
{listener_security}admin_listen: "127.0.0.1:{admin_port}"
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test" }}
store: {{module: memory}}
admin_require_mtls: false
advanced:
  worker_threads: 2
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{admin_digest}" }}
auth:
  chain:
    - keys
  signing_key: {{ file: "{key}" }}
  admin_auth:
    - admin-tokens
groups:
  g:
    limits:
      - {{ budget: 1000000, per: day }}
providers:
  mock:
    api_key: {{ env: MOCK_KEY }}
pools:
  models:
    test-model:
      provider: mock
  op:
    members:
      - model: test-model
    on_exhausted: least_bad
"#,
            key = dir.join("signing.key").display(),
        ),
    )
    .unwrap();
}

fn write_heterogeneous_configs(
    dir: &Path,
    data_port: u16,
    admin_port: u16,
    listener: Listener<'_>,
    extra: &str,
) {
    write_configs(dir, data_port, admin_port, listener);
    std::fs::write(
        dir.join("providers.yaml"),
        "mock:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:9\"\nmock-oa:\n  protocol: openai\n  base_url: \"http://127.0.0.1:9\"\n",
    )
    .unwrap();
    let config = dir.join("config.yaml");
    let text = read_to_string(&config)
        .replace(
            "  mock:\n    api_key: { env: MOCK_KEY }\n",
            "  mock:\n    api_key: { env: MOCK_KEY }\n  mock-oa:\n    api_key: { env: MOCK_KEY }\n",
        )
        .replace(
            "    test-model:\n      provider: mock\n",
            "    test-model:\n      provider: mock\n    oa-model:\n      provider: mock-oa\n",
        )
        .replace(
            "      - model: test-model\n    on_exhausted: least_bad\n",
            "      - model: test-model\n      - model: oa-model\n    on_exhausted: least_bad\n",
        );
    assert!(
        text.contains("mock-oa:") && text.contains("- model: oa-model"),
        "the heterogeneous fixture took: {text}"
    );
    std::fs::write(&config, format!("{text}{extra}")).unwrap();
}

fn blank_volatile(line: &str) -> String {
    let mut out = String::new();

    let ts_re_match = |s: &str| -> Option<usize> {
        if s.len() < 20 {
            return None;
        }
        let b = s.as_bytes();
        let ok_digit = |i: usize| b.get(i).is_some_and(|c| c.is_ascii_digit());
        if (0..4).all(ok_digit)
            && b[4] == b'-'
            && (5..7).all(ok_digit)
            && b[7] == b'-'
            && (8..10).all(ok_digit)
            && b[10] == b'T'
            && (11..13).all(ok_digit)
            && b[13] == b':'
            && (14..16).all(ok_digit)
            && b[16] == b':'
            && (17..19).all(ok_digit)
        {
            let mut i = 19;
            if b.get(i) == Some(&b'.') {
                i += 1;
                while b.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
            }
            if b.get(i) == Some(&b'Z') {
                i += 1;
            }
            return Some(i);
        }
        None
    };
    let mut rest = line;
    if let Some(n) = ts_re_match(rest) {
        out.push_str("<TS>");
        rest = &rest[n..];
    }
    out.push_str(rest);
    let line = out;

    let line = {
        let mut s = String::new();
        let mut rest = line.as_str();
        loop {
            if let Some(pos) = rest.find("version=\"") {
                s.push_str(&rest[..pos]);
                s.push_str("version=\"<V>\"");
                let after = &rest[pos + 9..];
                match after.find('"') {
                    Some(end) => rest = &after[end + 1..],
                    None => {
                        break;
                    }
                }
            } else {
                s.push_str(rest);
                break;
            }
        }
        s
    };

    let mut line = line;
    if let Some(pos) = line.find("diag=BUSBAR-") {
        let after = &line[pos + "diag=BUSBAR-".len()..];
        let digits = after.chars().take_while(char::is_ascii_digit).count();
        let start = if line[..pos].ends_with(' ') {
            pos - 1
        } else {
            pos
        };
        line.replace_range(start..pos + "diag=BUSBAR-".len() + digits, "");
    }
    line
}

#[test]
fn boot_lines_match_1_5_5_shape() {
    let dir = fixture_dir();
    let data_port = free_port();
    let admin_port = free_port();
    write_configs(&dir, data_port, admin_port, Listener::Plaintext);

    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();

    let mut child = common::boot::Reap(
        Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .env_remove("BUSBAR_PROVIDERS")
            .env("MOCK_KEY", "x")
            .env("BUSBAR_ADMIN_TOKEN", "boot-lines-test-admin-token")
            .env("RUST_LOG", "info")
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
        common::boot::log_shows_data_and_admin_listening(&read_to_string(&log_path))
    });
    assert!(
        booted,
        "busbar did not reach 'listening' (data and admin) within 30s; log:\n{}",
        read_to_string(&log_path)
    );

    let data_ready = wait_for(Duration::from_secs(30), || healthz_ok(data_port));
    assert!(
        data_ready,
        "data listener on 127.0.0.1:{data_port} never answered /healthz within 30s; log:\n{}",
        read_to_string(&log_path)
    );
    let admin_ready = wait_for(Duration::from_secs(30), || healthz_ok(admin_port));
    assert!(
        admin_ready,
        "admin listener on 127.0.0.1:{admin_port} never answered /healthz within 30s; log:\n{}",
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

    let exited = wait_for(Duration::from_secs(60), || {
        child.try_wait().expect("try_wait").is_some()
    });
    if !exited {
        let _ = child.kill();
        panic!(
            "busbar did not drain within 60s of SIGTERM; log:\n{}",
            read_to_string(&log_path)
        );
    }

    let log_text = read_to_string(&log_path);
    let mut lines: Vec<String> = log_text
        .lines()
        .map(strip_ansi)
        .filter(|l| l.contains("INFO") || l.contains("WARN") || l.contains("ERROR"))
        .map(|l| as_1_6_line(&blank_volatile(&l)))
        .collect();

    sort_consecutive_runs(&mut lines, |l| l.contains("pool exhaustion policy pool="));

    sort_consecutive_runs(&mut lines, |l| l.contains("INFO busbar listening listen="));

    let expected = vec![
        // 1.6 states the crypto backend and the data workers on the start line (docs/migration-1.6.md,
        // log-line changes).
        "<TS>  INFO busbar starting version=\"<V>\" crypto_backend=\"software\" crypto_module=\"<M>\" data_workers=<N>".to_string(),
        "<TS>  INFO config is mutable; admin-API changes are held by the in-memory Store: live changes last until restart, restart-only changes are refused (BUSBAR-8016) overlay=configured Store".to_string(),
        "<TS>  INFO metadata protection: 11 hosts blocked (--print-metadata-blocklist to view)"
            .to_string(),
        "<TS>  INFO plugins: disabled (plugins.enabled is false; tarballs in the directory are inert)"
            .to_string(),
        // 1.5.5's `pool exhaustion policy` line is not said in 1.6 (the pool's policy is its plane's
        // setting, read back from the admin API; docs/migration-1.6.md, log-line changes).
        "<TS>  WARN store: in-memory (ephemeral) - keys, groups' usage, and ledgers reset on restart; configure a durable store plugin for persistence".to_string(),
        "<TS>  INFO reliability state (breakers, cooldowns, latency, hard-down) starts fresh on boot and is re-learned from live traffic".to_string(),
        "<TS>  INFO native API surface mounted transport=\"json/v1\" prefix=/api/v1/admin".to_string(),
        format!("<TS>  INFO busbar listening listen=127.0.0.1:{data_port}"),
        format!("<TS>  INFO busbar listening listen=127.0.0.1:{admin_port}"),
        // 1.6 says the signal alone, then the drain's phases; the money phase is where 1.5.5's budget
        // and metering flushes were said (docs/migration-1.6.md, log-line changes).
        "<TS>  INFO shutdown signal received".to_string(),
        "<TS>  INFO shutdown drain: phase=requests".to_string(),
        "<TS>  INFO shutdown drain: phase=money".to_string(),
        "<TS>  INFO shutdown drain: phase=retire".to_string(),
    ];

    // RULED (integrator PM, D-ENGINE-OWNER-Q-2): the 1.5.5 shape is kept when every 1.5.5 line is
    // present in the same relative order, a line 1.6 adds between them permitted; the 1.5.5 lines 1.6
    // changed are expected in their 1.6 wording, each listed in docs/migration-1.6.md (log-line changes). The two `busbar listening`
    // lines are one step, in either order (the binds come up concurrently).
    let mut steps: Vec<Vec<String>> = Vec::new();
    for line in expected {
        let listening = line.contains("INFO busbar listening listen=");
        match steps.last_mut() {
            Some(step) if listening && step[0].contains("INFO busbar listening listen=") => {
                step.push(line);
            }
            _ => steps.push(vec![line]),
        }
    }
    if let Err(why) = in_1_5_5_order(&lines, &steps) {
        panic!(
            "boot INFO+ lines lost the 1.5.5 shape: {why}\nINFO+ lines:\n{}\n(raw log follows):\n{log_text}",
            lines.join("\n")
        );
    }

    // The configured Store owns mutable configuration: no retired JSON overlay file is created.
    // The one-time upgrade of this 1.5.5-shape config guards the old default overlay path with a
    // directory holding `busbar-1.6-folded` (MIGRATE-ON-BOOT 5c, present or absent; see
    // docs/migration-1.6.md#155-deployments-that-used-a-configuration-overlay), so a still-running 1.5.5 cannot write an overlay there.
    let overlay = dir.join("busbar-overlay.json");
    assert!(
        !overlay.is_file(),
        "the configured Store owns mutable configuration; no retired JSON overlay is created"
    );
    assert!(
        !overlay.exists() || overlay.join("busbar-1.6-folded").is_file(),
        "{} exists and is not the upgrade's 1.6 guard directory",
        overlay.display()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn allow_all_metadata_boot_line_is_the_warn() {
    let dir = fixture_dir();
    let data_port = free_port();
    let admin_port = free_port();
    write_configs(&dir, data_port, admin_port, Listener::Plaintext);
    let config = dir.join("config.yaml");
    let mut text = read_to_string(&config);
    text.push_str("security:\n  allow_all_metadata: true\n");
    std::fs::write(&config, text).unwrap();

    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let mut child = common::boot::Reap(
        Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", &config)
            .env_remove("BUSBAR_PROVIDERS")
            .env("MOCK_KEY", "x")
            .env("BUSBAR_ADMIN_TOKEN", "boot-lines-test-admin-token")
            .env("RUST_LOG", "info")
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
        common::boot::log_shows_data_and_admin_listening(&read_to_string(&log_path))
    });
    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(child.id().to_string())
        .status();
    if !wait_for(Duration::from_secs(60), || {
        child.try_wait().expect("try_wait").is_some()
    }) {
        let _ = child.kill();
        let _ = child.wait();
    }
    let log_text = read_to_string(&log_path);
    assert!(booted, "busbar did not reach 'listening'; log:\n{log_text}");

    let metadata_lines: Vec<String> = log_text
        .lines()
        .map(strip_ansi)
        .map(|l| blank_volatile(&l))
        .filter(|l| l.contains("metadata protection"))
        .collect();
    // 1.6.0 retires the carve-out (BUSBAR-3136, #293): the upgrade removes the key with one
    // value-free BUSBAR-3411 WARN, and the boot keeps metadata protection on.
    let carve_out_lines: Vec<String> = log_text
        .lines()
        .map(strip_ansi)
        .map(|l| blank_volatile(&l))
        .filter(|l| l.contains("removed the retired cloud-metadata carve-out"))
        .collect();
    assert_eq!(
        carve_out_lines,
        vec![
            "<TS>  WARN BUSBAR-3411: removed the retired cloud-metadata carve-out key(s) security.allow_all_metadata; 1.6.0 refuses cloud metadata for every outbound connection and no configuration admits it, so a destination they reached is now refused (use workload-identity federation for instance credentials)"
                .to_string()
        ],
        "the allow_all_metadata boot line is the documented BUSBAR-3411 WARN, once; log:\n{log_text}"
    );
    assert_eq!(
        metadata_lines,
        vec![
            "<TS>  INFO metadata protection: 11 hosts blocked (--print-metadata-blocklist to view)"
                .to_string()
        ],
        "a retired allow_all_metadata leaves metadata protection on; log:\n{log_text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

const HETEROGENEOUS: &str = "heterogeneous pool";

fn boot_heterogeneous_until_listening(dir: &Path) -> String {
    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let mut child = common::boot::Reap(
        Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .env_remove("BUSBAR_PROVIDERS")
            .env("MOCK_KEY", "x")
            .env("BUSBAR_ADMIN_TOKEN", "boot-lines-test-admin-token")
            .env("RUST_LOG", "info")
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
        common::boot::log_shows_data_and_admin_listening(&read_to_string(&log_path))
    });
    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(child.id().to_string())
        .status();
    if !wait_for(Duration::from_secs(60), || {
        child.try_wait().expect("try_wait").is_some()
    }) {
        let _ = child.kill();
        let _ = child.wait();
    }
    let log_text = read_to_string(&log_path);
    assert!(booted, "busbar did not reach 'listening'; log:\n{log_text}");
    log_text
}

fn boot_heterogeneous_until_refused(dir: &Path, env: &[(&str, &str)]) -> String {
    let mut command = Command::new(common::boot::exe());
    command
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env("MOCK_KEY", "x")
        .env("BUSBAR_ADMIN_TOKEN", "boot-lines-test-admin-token")
        .env("RUST_LOG", "info");
    for (key, value) in env {
        command.env(key, value);
    }
    let out = command.output().expect("run busbar");
    let log_text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "busbar must refuse this config; log:\n{log_text}"
    );
    log_text
}

/// The 0-based index of the first line holding `needle`, every line ANSI-stripped.
fn line_of(log_text: &str, needle: &str) -> Option<usize> {
    log_text
        .lines()
        .map(strip_ansi)
        .position(|l| l.contains(needle))
}

fn heterogeneous_lines(log_text: &str) -> usize {
    log_text
        .lines()
        .map(strip_ansi)
        .filter(|l| l.contains(HETEROGENEOUS))
        .count()
}

#[test]
fn heterogeneous_pool_warning_is_printed_once_in_the_1_5_5_slot() {
    let dir = fixture_dir();
    let data_port = free_port();
    let admin_port = free_port();
    write_heterogeneous_configs(&dir, data_port, admin_port, Listener::Plaintext, "");

    let log_text = boot_heterogeneous_until_listening(&dir);
    let lines: Vec<String> = log_text
        .lines()
        .map(strip_ansi)
        .filter(|l| l.contains("INFO") || l.contains("WARN") || l.contains("ERROR"))
        .filter(|l| {
            l.contains("metadata protection") || l.contains(HETEROGENEOUS) || l.contains("plugins:")
        })
        .map(|l| blank_volatile(&l))
        .collect();
    assert_eq!(
        lines,
        vec![
            "<TS>  INFO metadata protection: 11 hosts blocked (--print-metadata-blocklist to view)"
                .to_string(),
            "<TS>  WARN heterogeneous pool: cross-protocol failover translates via the IR and may not preserve all provider features pool=op protocols=anthropic+openai"
                .to_string(),
            "<TS>  INFO plugins: disabled (plugins.enabled is false; tarballs in the directory are inert)"
                .to_string(),
        ],
        "the boot narrates each advisory once, in the 1.5.5 slot; log:\n{log_text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn heterogeneous_pool_warning_survives_a_gate_refusal() {
    let dir = fixture_dir();
    let data_port = free_port();
    let admin_port = free_port();
    write_heterogeneous_configs(
        &dir,
        data_port,
        admin_port,
        Listener::Plaintext,
        "  bad:\n    members:\n      - model: test-model\n        weight: 0\n",
    );

    let log_text = boot_heterogeneous_until_refused(&dir, &[]);
    assert_eq!(
        heterogeneous_lines(&log_text),
        1,
        "a gate refusal keeps exactly one copy of the advisories; log:\n{log_text}"
    );
    let warned = line_of(&log_text, HETEROGENEOUS).expect("the advisory is printed");
    let refused = line_of(&log_text, "weight must be >= 1")
        .unwrap_or_else(|| panic!("the gate names its refusal; log:\n{log_text}"));
    assert!(
        warned < refused,
        "the advisory comes before the gate refusal; log:\n{log_text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn heterogeneous_pool_warning_is_printed_once_before_a_tls_refusal() {
    let dir = fixture_dir();
    let data_port = free_port();
    let admin_port = free_port();
    write_heterogeneous_configs(
        &dir,
        data_port,
        admin_port,
        Listener::Tls {
            cert_env: "BB_T3_CERT",
            key_env: "BB_T3_KEY",
        },
        "",
    );

    let log_text =
        boot_heterogeneous_until_refused(&dir, &[("BB_T3_CERT", "junk"), ("BB_T3_KEY", "junk")]);
    assert_eq!(
        heterogeneous_lines(&log_text),
        1,
        "a refusal after export open keeps exactly one copy of the advisories; log:\n{log_text}"
    );
    let warned = line_of(&log_text, HETEROGENEOUS).expect("the advisory is printed");
    let refused = line_of(&log_text, "TLS configuration error")
        .unwrap_or_else(|| panic!("the TLS bind names its refusal; log:\n{log_text}"));
    assert!(
        warned < refused,
        "the advisory comes before the TLS refusal; log:\n{log_text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A 1.6 line with what varies by host and build blanked, as `blank_volatile` blanks the version:
/// the start line's `crypto_module` (it names the build's version) and `data_workers` (one per usable
/// core), and a drain line's progress after its phase (`shutdown drain: phase=<p>` is the line's word).
fn as_1_6_line(line: &str) -> String {
    let mut line = line.to_owned();
    if let Some(at) = line.find("crypto_module=\"") {
        let from = at + "crypto_module=\"".len();
        if let Some(len) = line[from..].find('"') {
            line.replace_range(from..from + len, "<M>");
        }
    }
    if let Some(at) = line.find("data_workers=") {
        let from = at + "data_workers=".len();
        let len = line[from..].bytes().take_while(u8::is_ascii_digit).count();
        line.replace_range(from..from + len, "<N>");
    }
    if let Some(at) = line.find("shutdown drain: phase=") {
        let from = at + "shutdown drain: phase=".len();
        let len = line[from..]
            .find(|c: char| c.is_whitespace())
            .unwrap_or(line.len() - from);
        line.truncate(from + len);
    }
    line
}

/// Whether every step's lines are in `lines`, unchanged, each step after the one before it (the lines of
/// one step in any order); lines between them are permitted. `Err` names the first step that is not.
fn in_1_5_5_order(lines: &[String], steps: &[Vec<String>]) -> Result<(), String> {
    let mut from = 0;
    for step in steps {
        let mut last = from;
        for want in step {
            match lines[from..].iter().position(|line| line == want) {
                Some(at) => last = last.max(from + at + 1),
                None if lines.contains(want) => {
                    return Err(format!(
                        "`{want}` is said, but before a 1.5.5 line it follows"
                    ));
                }
                None => return Err(format!("`{want}` is not said (or not said unchanged)")),
            }
        }
        from = last;
    }
    Ok(())
}

fn sort_consecutive_runs(lines: &mut Vec<String>, pred: impl Fn(&str) -> bool) {
    let mut out = Vec::with_capacity(lines.len());
    let mut run: Vec<String> = Vec::new();
    for line in lines.drain(..) {
        if pred(&line) {
            run.push(line);
        } else {
            if !run.is_empty() {
                run.sort();
                out.append(&mut run);
            }
            out.push(line);
        }
    }
    if !run.is_empty() {
        run.sort();
        out.append(&mut run);
    }
    *lines = out;
}

fn healthz_ok(port: u16) -> bool {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(2))).ok();
    if stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut buf = Vec::new();
    if stream.read_to_end(&mut buf).is_err() {
        return false;
    }
    let text = String::from_utf8_lossy(&buf);
    text.starts_with("HTTP/1.1 200") || text.starts_with("HTTP/1.0 200")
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

fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for c2 in chars.by_ref() {
                if c2 == 'm' {
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

fn read_to_string(path: &Path) -> String {
    let mut s = String::new();
    if let Ok(mut f) = std::fs::File::open(path) {
        let _ = f.read_to_string(&mut s);
    }
    s
}
