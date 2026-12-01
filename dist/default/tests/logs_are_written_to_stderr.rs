// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Busbar's log stream is stderr, always, as in 1.5.5: a server serving HTTP (no plane in stdio line
//! mode) writes its log lines to stderr and nothing at all to stdout, so stdout stays free for a
//! plane that serves its protocol there (`--stdio`, whose stdout `mcp_stdio_serve` pins).

#![cfg(unix)]

use crate::common;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn a_serving_gateway_logs_to_stderr_and_writes_nothing_to_stdout() {
    let dir = std::env::temp_dir().join(format!("busbar-log-stream-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let data_port = common::boot::free_port();
    let admin_port = common::boot::free_port();
    std::fs::write(dir.join("providers.yaml"), "{}\n").unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "config_version: 1\n\
             listen: \"127.0.0.1:{data_port}\"\n\
             listen_insecure_transport: {{accept: [plaintext], reason: \"loopback test listener\"}}\n\
             admin_listen: \"127.0.0.1:{admin_port}\"\n\
             admin_listen_insecure_transport: {{accept: [plaintext], reason: \"loopback test admin listener\"}}\n\
             store: {{module: memory}}\nadmin_require_mtls: false\n\
             auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {{allowed_pools: [\"*\"]}}\n\
             providers: {{}}\n"
        ),
    )
    .unwrap();

    let stdout_path = dir.join("stdout.log");
    let stderr_path = dir.join("stderr.log");
    let mut child = common::boot::Reap(
        Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .env_remove("BUSBAR_PROVIDERS")
            .env_remove("RUST_LOG")
            .arg("--log")
            .arg("info")
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&stdout_path).unwrap())
            .stderr(std::fs::File::create(&stderr_path).unwrap())
            .spawn()
            .expect("spawn busbar"),
    );
    let read = |path: &std::path::Path| std::fs::read_to_string(path).unwrap_or_default();

    let deadline = Instant::now() + Duration::from_secs(30);
    while !common::boot::log_shows_data_and_admin_listening(&read(&stderr_path)) {
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!(
                "busbar exited before listening (status {status:?});\nstdout:\n{}\nstderr:\n{}",
                read(&stdout_path),
                read(&stderr_path)
            );
        }
        assert!(
            Instant::now() < deadline,
            "the boot log lines must reach stderr within 30s;\nstdout:\n{}\nstderr:\n{}",
            read(&stdout_path),
            read(&stderr_path)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();

    let (stdout, stderr) = (read(&stdout_path), read(&stderr_path));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        stderr.contains("busbar starting"),
        "the log stream is stderr: {stderr}"
    );
    assert!(
        stdout.is_empty(),
        "logging writes nothing to stdout, got:\n{stdout}"
    );
}

/// UD-45: a node started with a `--log` that is not a filter, and with `RUST_LOG` set, boots and
/// serves at `info`. Its first lines carry one warning for each: `--log` is not used (naming the
/// grammar), and `RUST_LOG` is ignored (naming `log:` and `--log`, never its value).
#[test]
fn a_bad_log_flag_and_a_set_rust_log_warn_once_and_the_node_serves_at_info() {
    let dir = std::env::temp_dir().join(format!("busbar-log-flag-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let data_port = common::boot::free_port();
    let admin_port = common::boot::free_port();
    std::fs::write(dir.join("providers.yaml"), "{}\n").unwrap();
    // A 1.6.0 document (stamped), so the start is one process image: a 1.5.5 file is upgraded on
    // boot and the process re-executes onto the stamped file, which is a second start.
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "config_version: 1\n\
             listen: \"127.0.0.1:{data_port}\"\n\
             listen_insecure_transport: {{accept: [plaintext], reason: \"loopback test listener\"}}\n\
             admin_listen: \"127.0.0.1:{admin_port}\"\n\
             admin_listen_insecure_transport: {{accept: [plaintext], reason: \"loopback test admin listener\"}}\n\
             store: {{module: memory}}\nadmin_require_mtls: false\n\
             auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {{allowed_pools: [\"*\"]}}\n\
             providers: {{}}\n"
        ),
    )
    .unwrap();

    let stderr_path = dir.join("stderr.log");
    let mut child = common::boot::Reap(
        Command::new(common::boot::exe())
            .arg("--log")
            .arg("debgu")
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .env_remove("BUSBAR_PROVIDERS")
            .env("RUST_LOG", "trace,secret-looking-value")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&stderr_path).unwrap())
            .spawn()
            .expect("spawn busbar"),
    );
    let read = || std::fs::read_to_string(&stderr_path).unwrap_or_default();

    let deadline = Instant::now() + Duration::from_secs(30);
    while !(common::boot::log_shows_data_and_admin_listening(&read())
        && common::boot::healthz_answers(data_port))
    {
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!(
                "a bad --log must not stop the boot (status {status:?});\nstderr:\n{}",
                read()
            );
        }
        assert!(
            Instant::now() < deadline,
            "the node must boot and serve within 30s;\nstderr:\n{}",
            read()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    let stderr = read();
    let _ = std::fs::remove_dir_all(&dir);

    let flag: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("the log filter from --log is not used"))
        .collect();
    assert_eq!(flag.len(), 1, "one --log warning:\n{stderr}");
    assert!(flag[0].contains("WARN"), "{stderr}");
    assert!(
        flag[0].contains("\\\"debgu\\\"") || flag[0].contains("\"debgu\""),
        "{stderr}"
    );
    assert!(
        flag[0].contains("busbar=debug"),
        "the grammar is named: {stderr}"
    );
    let rust_log: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("RUST_LOG is set and is ignored"))
        .collect();
    assert_eq!(rust_log.len(), 1, "one RUST_LOG warning:\n{stderr}");
    assert!(
        rust_log[0].contains("--log") && rust_log[0].contains("`log:`"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("secret-looking-value"),
        "RUST_LOG's value is never echoed:\n{stderr}"
    );
    // The first lines: both warnings come before the boot's own start line.
    let at = |needle: &str| stderr.find(needle).unwrap_or(usize::MAX);
    assert!(
        at("the log filter from --log") < at("busbar starting")
            && at("RUST_LOG is set") < at("busbar starting"),
        "{stderr}"
    );
    // The filter in force is info: no debug or trace line was written.
    assert!(
        !stderr
            .lines()
            .any(|line| line.contains(" DEBUG ") || line.contains(" TRACE ")),
        "{stderr}"
    );
}
