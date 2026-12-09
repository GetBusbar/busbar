// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![cfg(unix)]
#![cfg(linked_section_decisions)]

use crate::common;

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ADMIN_TOKEN: &str = "decisions-served-admin";
const PROVIDER_KEY: &str = "decisions-served-provider-key";

const REQUEST: &str = "{ \"state\" : {\"session\":\"served\",\"n\":[1, 2 ,3]},\n  \"context\":{} }";

const SUCCESS: &str =
    "{\"request_id\" : \"req_served\", \"usage\":{\"units\":42},\"answers\":{\"decision\":\"approve\"}}";

type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

fn far_end(answer: &'static str) -> (u16, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the far end");
    let port = listener.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let log = log.clone();
            std::thread::spawn(move || {
                if let Some(req) = common::upstream::read_request(&mut conn) {
                    log.lock().unwrap().push(req);
                    use std::io::Write as _;
                    let _ = write!(
                        conn,
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                        answer.len()
                    );
                }
            });
        }
    });
    (port, seen)
}

fn fixture_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "busbar-decisions-served-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write_configs(dir: &Path, upstream: u16, data: u16, admin: u16, protocol: &str, model: &str) {
    let admin_sha256 = busbar_contract::redacted::sha256_hex(ADMIN_TOKEN.as_bytes());
    std::fs::write(
        dir.join("providers.yaml"),
        format!("typesafe:\n  protocol: {protocol}\n  base_url: \"http://127.0.0.1:{upstream}\"\n"),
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
            r#"config_version: 1
listen: "127.0.0.1:{data}"
admin_listen: "127.0.0.1:{admin}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
store: {{module: memory}}
admin_require_mtls: false
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{admin_sha256}" }}
auth:
  chain:
    - keys
  signing_key: {{ file: "{signing}" }}
  admin_auth:
    - admin-tokens
providers:
  typesafe:
    api_key: {{ env: JEV_PROVIDER_KEY }}
    auth: bearer
    allow_private: true
decisions:
  # #297: the relay's upstream is plaintext loopback; only this plane's own acceptance admits it.
  insecure_transport: {{ accept: plaintext, reason: "loopback test upstream" }}
  # This date is the release of this synthetic relay fixture, not a provider model.
  catalog:
    {model}:
      description: "Busbar Decisions HTTP relay test fixture (not a provider model)"
      release_date: "2026-11-09"
  models:
    {model}:
      provider: typesafe
  rate_card:
    {model}: {{ units: {{ decision: 1, request: 0, input_tokens: 0, output_tokens: 0 }} }}
"#,
            signing = dir.join("signing.key").display()
        ),
    )
    .unwrap();
}

fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    token: Option<&str>,
) -> (u16, String) {
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    rt.block_on(async {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("client");
        let mut req = match method {
            "POST" => client.post(format!("http://{addr}{path}")),
            _ => client.get(format!("http://{addr}{path}")),
        };
        if let Some(t) = token {
            req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {t}"));
        }
        if let Some(b) = body {
            req = req
                .header("content-type", "application/json")
                .body(b.to_string());
        }
        if path == "/v1/systemone" {
            req = req.header(reqwest::header::ACCEPT_ENCODING, "gzip, br");
        }
        let resp = req.send().await.expect("request");
        let status = resp.status().as_u16();
        (status, resp.text().await.unwrap_or_default())
    })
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

#[test]
fn a_booted_busbar_serves_post_v1_systemone() {
    let (far, seen) = far_end(SUCCESS);
    let dir = fixture_dir("one-model");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    write_configs(&dir, far, data, admin, "jev", "jev-1");
    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let mut child = common::boot::Reap(
        Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .env_remove("BUSBAR_PROVIDERS")
            .env("JEV_PROVIDER_KEY", PROVIDER_KEY)
            .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
            .stdout(log)
            .stderr(log_err)
            .spawn()
            .expect("spawn busbar"),
    );
    let _dump = common::boot::DumpOnPanic(&log_path);
    let read = || std::fs::read_to_string(&log_path).unwrap_or_default();
    let booted = wait_for(Duration::from_secs(30), || {
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!(
                "busbar exited before listening ({status:?}); log:\n{}",
                read()
            );
        }
        common::boot::healthz_answers(data)
    });
    assert!(
        booted,
        "busbar did not reach 'listening' in 30s; log:\n{}",
        read()
    );
    let (_, minted) = http_request(
        &format!("127.0.0.1:{admin}"),
        "POST",
        "/api/v1/admin/keys",
        Some(r#"{"name":"decisions-served","allowed_pools":["*"],"allowed_decisions":["*"]}"#),
        Some(ADMIN_TOKEN),
    );
    let token = minted
        .split("\"token\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("the admin API must mint a key: {minted}"))
        .to_string();
    let data_addr = format!("127.0.0.1:{data}");
    let absent = http_request(
        &data_addr,
        "POST",
        "/.decisions-served/no-such-route-any-plane-could-own",
        Some("{}"),
        Some(&token),
    );
    let served = http_request(
        &data_addr,
        "POST",
        "/v1/systemone",
        Some(REQUEST),
        Some(&token),
    );
    // What this key is listed on this boot (the names admission approves its call of): read
    // beside the minted record when the call is refused, so a refusal says which walk it lacks.
    let listed = http_request(&data_addr, "GET", "/v1/models", None, Some(&token));
    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(child.id().to_string())
        .status();
    if !wait_for(Duration::from_secs(15), || {
        child.try_wait().expect("try_wait").is_some()
    }) {
        let _ = child.kill();
    }
    let seen = seen.lock().unwrap().clone();
    // The document this boot served: a 1.5.5-shaped config.yaml is upgraded and rewritten in place
    // before the restarted boot serves it. The directory (this, and the node's log `_dump` prints on
    // a panic) is kept until every assertion has held.
    let served_config = std::fs::read_to_string(dir.join("config.yaml")).unwrap_or_default();

    assert_ne!(
        served.0, absent.0,
        "POST /v1/systemone answers {}, the absence code a path no plane owns answers on this boot: \
         one decisions model is configured and no route serves its operation: {served:?}",
        absent.0
    );
    assert_eq!(
        served,
        (200, SUCCESS.to_string()),
        "the caller receives the far end's 200 bytes; the minted key: {}\nthe key's \
         GET /v1/models: {listed:?}\nthe served config.yaml:\n{served_config}",
        minted.replace(token.as_str(), "<token>")
    );
    assert_eq!(seen.len(), 1, "exactly one request reached the far end");
    let (head, body) = &seen[0];
    assert!(
        head.starts_with("POST /v1/systemone "),
        "the far end is asked at the plane's path: {head}"
    );
    let coding: Vec<_> = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("accept-encoding"))
        .map(|(_, value)| value.trim())
        .collect();
    assert_eq!(coding, ["identity"]);
    assert_eq!(
        body.as_slice(),
        REQUEST.as_bytes(),
        "the far end receives the caller's bytes"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A NanoJev request naming the configured model, as `/docs/decisions/#endpoints` states it.
const NANOJEV_REQUEST: &str = "{\"model\":\"nano-1\",\"states\":[{\"id\":\"s1\",\"state\":\"I was charged twice.\",\
\"questions\":{\"billing\":{\"type\":\"boolean\",\"instructions\":\"Is this message about billing?\"}}}]}";

/// The NanoJev far end's answer (the plane's `nanojev-predicate` xdialect case).
const NANOJEV_SUCCESS: &str =
    "{\"schema_version\":\"openjev-toy-inference-v1\",\"execution\":{\"states\":1,\
\"questions\":1},\"states\":[{\"id\":\"s1\",\"answers\":{\"billing\":{\"type\":\"boolean\",\
\"probabilities\":{\"false\":0.1,\"true\":0.9},\"p_true\":0.9,\"value\":true}}}]}";

/// `POST /api/evaluate` to a `nanojev` model is relayed (docs/decisions.md, "Which endpoint reaches
/// which model's dialect"): the far end is asked once at its own path with the caller's bytes, and
/// the caller receives the far end's 200 bytes.
#[test]
fn a_booted_busbar_relays_post_api_evaluate_to_a_nanojev_model() {
    let (far, seen) = far_end(NANOJEV_SUCCESS);
    let dir = fixture_dir("nanojev");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    write_configs(&dir, far, data, admin, "nanojev", "nano-1");
    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let mut child = common::boot::Reap(
        Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .env_remove("BUSBAR_PROVIDERS")
            .env("JEV_PROVIDER_KEY", PROVIDER_KEY)
            .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
            .stdout(log)
            .stderr(log_err)
            .spawn()
            .expect("spawn busbar"),
    );
    let _dump = common::boot::DumpOnPanic(&log_path);
    let read = || std::fs::read_to_string(&log_path).unwrap_or_default();
    let booted = wait_for(Duration::from_secs(30), || {
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!(
                "busbar exited before listening ({status:?}); log:\n{}",
                read()
            );
        }
        common::boot::healthz_answers(data)
    });
    assert!(
        booted,
        "busbar did not reach 'listening' in 30s; log:\n{}",
        read()
    );
    let (_, minted) = http_request(
        &format!("127.0.0.1:{admin}"),
        "POST",
        "/api/v1/admin/keys",
        Some(r#"{"name":"decisions-nanojev","allowed_pools":["*"],"allowed_decisions":["*"]}"#),
        Some(ADMIN_TOKEN),
    );
    let token = minted
        .split("\"token\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("the admin API must mint a key: {minted}"))
        .to_string();
    let served = http_request(
        &format!("127.0.0.1:{data}"),
        "POST",
        "/api/evaluate",
        Some(NANOJEV_REQUEST),
        Some(&token),
    );
    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(child.id().to_string())
        .status();
    if !wait_for(Duration::from_secs(15), || {
        child.try_wait().expect("try_wait").is_some()
    }) {
        let _ = child.kill();
    }
    let seen = seen.lock().unwrap().clone();

    assert_eq!(
        served,
        (200, NANOJEV_SUCCESS.to_string()),
        "the caller receives the nanojev far end's 200 bytes"
    );
    assert_eq!(seen.len(), 1, "exactly one request reached the far end");
    let (head, body) = &seen[0];
    assert!(
        head.starts_with("POST /api/evaluate "),
        "the far end is asked at NanoJev's own path: {head}"
    );
    assert_eq!(
        body.as_slice(),
        NANOJEV_REQUEST.as_bytes(),
        "the far end receives the caller's bytes"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
