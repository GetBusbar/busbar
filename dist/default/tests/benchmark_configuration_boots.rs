// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PUBLIC BENCHMARK'S DEPLOYMENT BOOTS AND SERVES, on the real default binary. The benchmarking
//! repository's `gateways/busbar/{config,providers}.gen.yaml.tmpl` (fixtures/benchmark-busbar, byte for
//! byte; the benchmark may not be changed) with only its two ports filled in, and its `env` file as stated
//! (`BENCH_MOCK_KEY`, `BENCH_BEDROCK_KEY`, an empty `BUSBAR_STATE_FILE`). Each catalog entry states only
//! `protocol` and `base_url`, as 1.5.5 accepted; all six dialects (openai, responses, anthropic, gemini,
//! cohere, bedrock) are in the one config. The node validates, boots, and answers the harness's call
//! (`POST /v1/chat/completions`, model `gpt-4o-mini`, `Authorization: Bearer bench-token`, as the
//! benchmark's openai ingress sends it) with 200 from a loopback mock upstream.
//!
//! Red while the linked llm plane's provider schema required `error_map` on a catalog entry
//! (BUSBAR-3015 `providers.yaml providers.mock-<dialect>: schema /required` for all six).

#![cfg(all(unix, linked_section_pools))]

use crate::common;

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CONFIG: &str = include_str!("fixtures/benchmark-busbar/config.gen.yaml.tmpl");
const PROVIDERS: &str = include_str!("fixtures/benchmark-busbar/providers.gen.yaml.tmpl");

/// The benchmark's `gateways/busbar/env`, as its launcher hands it to the gateway.
const ENV: &[(&str, &str)] = &[
    ("BENCH_MOCK_KEY", "dummy"),
    (
        "BENCH_BEDROCK_KEY",
        "AKIAMOCKACCESSKEY:mock-secret-access-key",
    ),
    ("BUSBAR_STATE_FILE", ""),
];

/// An OpenAI chat completion, the shape the benchmark's mock answers.
const COMPLETION: &str = r#"{"id":"chatcmpl-bench","object":"chat.completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#;

fn workdir() -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = std::env::temp_dir().join(format!(
        "busbar-benchmark-config-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The loopback mock every catalog entry points at: each request is answered with [`COMPLETION`].
/// The request line of every request it received is kept in `seen`.
fn mock(listener: TcpListener, seen: Arc<Mutex<Vec<String>>>) {
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            if let Some((head, _)) = common::upstream::read_request(&mut conn) {
                let line = head.lines().next().unwrap_or_default().to_owned();
                seen.lock().unwrap_or_else(|p| p.into_inner()).push(line);
                common::upstream::respond(&mut conn, 200, &COMPLETION);
            }
        }
    });
}

fn command(dir: &Path) -> Command {
    let mut command = Command::new(common::boot::exe());
    command
        .current_dir(dir)
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS");
    for (key, value) in ENV {
        command.env(key, value);
    }
    command
}

fn chat(port: u16) -> Result<(u16, String), String> {
    let body =
        r#"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}],"max_tokens":16}"#;
    let mut stream =
        TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("connect: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(
            format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\n\
                 Authorization: Bearer bench-token\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .map_err(|e| format!("write: {e}"))?;
    let mut buf = String::new();
    stream
        .read_to_string(&mut buf)
        .map_err(|e| format!("read: {e}"))?;
    let status = buf
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("no status line in {buf:?}"))?;
    Ok((status, buf))
}

#[test]
fn the_published_benchmark_configuration_boots_and_serves_gpt_4o_mini() {
    let dir = workdir();
    let upstream = TcpListener::bind("127.0.0.1:0").expect("bind the mock upstream");
    let mock_port = upstream.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    mock(upstream, Arc::clone(&seen));
    let data = common::boot::free_port();
    let config_path = dir.join("config.yaml");
    std::fs::write(
        &config_path,
        CONFIG.replace("{GW_PORT}", &data.to_string()).replace(
            "  mock-openai:\n",
            "  mock-openai:\n    insecure_transport: { accept: [plaintext], reason: \"benchmark loopback\" }\n",
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("providers.yaml"),
        PROVIDERS.replace("{MOCK_PORT}", &mock_port.to_string()),
    )
    .unwrap();
    let _ = common::boot::migrate(&config_path);

    let validated = command(&dir)
        .arg("--validate")
        .output()
        .expect("run --validate");
    let stderr = String::from_utf8_lossy(&validated.stderr);
    assert!(
        validated.status.success(),
        "the benchmark's deployment validates; stdout={} stderr={stderr}",
        String::from_utf8_lossy(&validated.stdout)
    );
    assert!(!stderr.contains("schema /required"), "{stderr}");

    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let mut node = common::boot::Reap(
        command(&dir)
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("boot the benchmark's deployment"),
    );
    let _dump = common::boot::DumpOnPanic(&log_path);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = node.0.try_wait().expect("try_wait") {
            panic!("the benchmark's node exited at boot ({status:?})");
        }
        assert!(Instant::now() < deadline, "/healthz never answered");
        if common::boot::healthz_answers(data) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let answer = chat(data);
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
    let (status, raw) = answer.expect("the harness's call is answered");
    assert_eq!(status, 200, "gpt-4o-mini is served; answer:\n{raw}");
    assert!(raw.contains("chat.completion"), "{raw}");
    let seen = seen.lock().unwrap_or_else(|p| p.into_inner()).clone();
    assert_eq!(
        seen.iter()
            .filter(|l| l.starts_with("POST ") && l.contains("/chat/completions"))
            .count(),
        1,
        "the call reached the mock upstream once; requests: {seen:?}"
    );
}
