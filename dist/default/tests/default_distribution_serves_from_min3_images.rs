// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DEFAULT DISTRIBUTION'S TRANSPORTS AND STORE ARE ITS LINKED MIN-3 IMAGES, end to end, on the REAL default
//! binary with no plugins directory: whatever serves here is linked into the build.
//!
//! - The data listener answers HTTP/1.1 and HTTP/2 (prior knowledge), and the admin listener answers the operator. Since
//!   4074625463 / 040c52e0cc (PM ruling NATIVE-LISTENER-BINDING-r1) a root listener is served only by an admitted MIN-3
//!   transport that declares the listener's slot (`D_LISTENER_SLOT`), so both answering is the linked http image serving.
//! - The admin API lists `busbar-transport-http`, `busbar-transport-webrtc` and `busbar-store-memory` as opened instances of
//!   their kinds: a door-linked row is never a kind instance; a MIN-3 image is one instance named by its identity.
//! - A chat call reaches a loopback upstream: the provider dial goes out through the linked http image, and the memory store
//!   records the call (the admin usage read names its model).
//!
//! The webrtc image's media rendezvous (an offer answered through the image) joins this file with the webrtc wiring
//! (STATUS-e6.md step 3); until then it is proved here as an opened transport instance.
//!
//! Red before the port (STATUS-e6.md): transport-http and transport-webrtc are door-era rows, so no linked image declares the
//! `listen` slot and the boot refuses the data listener.

#![cfg(unix)]

#[path = "common/boot.rs"]
mod boot;
#[path = "common/upstream.rs"]
mod upstream;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const ADMIN_TOKEN: &str = "min3-images-operator-token";
const MODEL: &str = "min3-test-model";

/// The data chain the boot test writes. `Keys`: the engine's own key verifier, its signing key generated for this run
/// by the binary under test (`--generate-signing-key`), every data request carrying a key the operator minted. `Empty`:
/// `auth.chain: []`, which the engine refuses at boot (BUSBAR-9007, nobody could be admitted).
#[derive(Clone, Copy)]
enum Chain {
    Keys,
    Empty,
}

/// One booted default binary on loopback ports, killed and cleaned up on drop.
struct Node {
    process: boot::Reap,
    dir: PathBuf,
    data: u16,
    admin: u16,
}

impl Node {
    /// Boot on fresh loopback ports. `operator`: bind the admin listener behind the linked admin-tokens image; `upstream`:
    /// route one model to that loopback TLS responder, its CA trusted for that destination alone.
    fn boot(upstream: Option<&upstream::Responder>, operator: bool) -> Self {
        Self::boot_with_planes(upstream, operator, false)
    }

    /// `planes`: add the data listener's `public_url`, so the routes whose challenge names the plane's public URL
    /// (mcp) are mounted too, and the format-2 `tools: { format: 2, canonical_uri, resource: { authorization_servers } }`:
    /// the audience the MCP plane is bound to (RFC 8707), `{MCP_AUDIENCE}` on the data listener, and the one
    /// issuer its protected resource metadata names (required), the admin listener. Every other linked plane's
    /// section is written empty (`agents: {}`, `decisions: {}`, `streams: {}`): a plane whose section the document
    /// does not write is not opened (LAW 7), and an empty section serves it at its defaults.
    fn boot_with_planes(
        upstream: Option<&upstream::Responder>,
        operator: bool,
        planes: bool,
    ) -> Self {
        let dir = workdir();
        let (data, admin) = (boot::free_port(), boot::free_port());
        let digest = busbar_contract::redacted::sha256_hex(ADMIN_TOKEN.as_bytes());
        let settings = format!("{{ sha256: \"{digest}\" }}");
        let sections = if planes {
            format!(
                "public_url: \"http://127.0.0.1:{data}\"\ntools:\n  format: 2\n  canonical_uri: \"{}\"\n  \
                 resource: {{ authorization_servers: [\"http://127.0.0.1:{admin}\"] }}\nagents: {{}}\ndecisions: {{}}\nstreams: {{}}\n",
                mcp_audience(data)
            )
        } else {
            String::new()
        };
        write_configs(
            &dir,
            data,
            admin,
            operator.then_some(settings.as_str()),
            upstream,
            Chain::Keys,
            &sections,
        );
        let log = std::fs::File::create(dir.join("out.log")).expect("the boot log");
        let process = boot::Reap(
            Command::new(boot::exe())
                .current_dir(&dir)
                .env("BUSBAR_CONFIG", dir.join("config.yaml"))
                .env("MOCK_KEY", "mock-upstream-key")
                .stdout(log.try_clone().expect("the boot log"))
                .stderr(log)
                .spawn()
                .expect("boot the default binary"),
        );
        let mut node = Node {
            process,
            dir,
            data,
            admin,
        };
        node.wait_ready();
        node
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("out.log")).unwrap_or_default()
    }

    fn wait_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = self.process.try_wait().expect("try_wait") {
                panic!(
                    "the default binary exited before serving ({status:?}); log:\n{}",
                    self.log()
                );
            }
            assert!(
                Instant::now() < deadline,
                "/healthz never answered on the data listener; log:\n{}",
                self.log()
            );
            // Ready when both listeners accept: the admin listener is bound after the data
            // listener's workers start, so a data answer alone does not mean the admin side is up.
            if boot::healthz_answers(self.data)
                && TcpStream::connect(("127.0.0.1", self.admin)).is_ok()
                && boot::log_shows_data_and_admin_listening(&self.log())
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn admin_get(&self, path: &str) -> (u16, String) {
        exchange(
            self.admin,
            "GET",
            &format!("/api/v1/admin{path}"),
            &format!("Authorization: Bearer {ADMIN_TOKEN}\r\n"),
            b"",
        )
    }

    /// Mint a data-plane key through the admin API (the `keys` verifier's credential). `audience`: a plane that binds
    /// one (MCP, its `canonical_uri`) admits only a key minted for exactly that audience. Grants are deny by default
    /// (docs/configuration.md, the grant rule): the key is granted every kind of every linked plane, so a request
    /// proves the plane's answer and, at MCP, the audience, never a missing grant.
    fn mint(&self, name: &str, audience: Option<&str>) -> String {
        let audience = audience
            .map(|uri| format!(r#","audience":"{uri}""#))
            .unwrap_or_default();
        let (status, minted) = exchange(
            self.admin,
            "POST",
            "/api/v1/admin/keys",
            &format!("Authorization: Bearer {ADMIN_TOKEN}\r\n"),
            format!(
                r#"{{"name":"{name}","allowed_pools":["*"],"allowed_tools":["*"],"allowed_agents":["*"],"allowed_decisions":["*"],"allowed_streams":["*"]{audience}}}"#
            )
            .as_bytes(),
        );
        assert!(
            (200..300).contains(&status),
            "the operator mints a key ({status}); log:\n{}",
            self.log()
        );
        minted
            .split("\"token\":\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .map(str::to_owned)
            .unwrap_or_else(|| panic!("the admin API minted no key token ({status})"))
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The MCP plane's audience on a data listener: its `canonical_uri`, the endpoint `/mcp`.
fn mcp_audience(data: u16) -> String {
    format!("http://127.0.0.1:{data}/mcp")
}

fn workdir() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-min3-images-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the test's work directory");
    dir
}

/// `operator`: the admin-tokens definition's `settings` (a YAML flow map) when the admin listener sits behind it.
/// `extra`: top-level sections appended as written.
fn write_configs(
    dir: &Path,
    data: u16,
    admin: u16,
    operator: Option<&str>,
    upstream: Option<&upstream::Responder>,
    chain: Chain,
    extra: &str,
) {
    let chain = match chain {
        Chain::Empty => "  chain: []\n".to_owned(),
        Chain::Keys => {
            let key = Command::new(boot::exe())
                .arg("--generate-signing-key")
                .output()
                .expect("generate a signing key");
            assert!(key.status.success(), "--generate-signing-key");
            let file = dir.join("signing.key");
            std::fs::write(&file, &key.stdout).expect("signing.key");
            format!(
                "  chain: [keys]\n  signing_key: {{ file: \"{}\" }}\n",
                file.display()
            )
        }
    };
    // The linked LLM plane requires the `providers` section (its describe's D_REQUIRES_SECTION; a model plane needs
    // its `providers`, docs/configuration.md): with no upstream the document carries it empty.
    let (catalog, routing) = upstream.map_or_else(
        || ("{}\n".to_owned(), "providers: {}\n".to_owned()),
        |upstream| {
            // The provider's credential goes only over TLS: the upstream is a TLS responder, and the
            // one trust store (`outbound.tls`, docs/configuration.md) trusts its private CA for that
            // destination alone (an IP entry matches the IP-literal dial; its anchors replace roots).
            let ca = upstream
                .ca_pem
                .as_ref()
                .expect("the provider upstream is a TLS responder");
            let ca = busbar_contract::json::to_string(ca).expect("a YAML-compatible PEM string");
            (
                format!(
                    "mock:\n  protocol: openai\n  base_url: \"{}\"\n  error_map: {{}}\n",
                    upstream.url()
                ),
                format!(
                    "providers:\n  mock:\n    api_key: {{ env: MOCK_KEY }}\n    allow_private: true\npools:\n  models:\n    {MODEL}:\n      provider: mock\n\
                     outbound:\n  tls:\n    destinations:\n      - match: \"127.0.0.1\"\n        trust_anchors: [{ca}]\n"
                ),
            )
        },
    );
    std::fs::write(dir.join("providers.yaml"), catalog).expect("providers.yaml");
    let (operator, admin_auth) = operator.map_or_else(
        || (String::new(), ""),
        |settings| {
            (
                format!("identity-providers:\n  admin-tokens: {{ module: admin-tokens, settings: {settings} }}\n"),
                "  admin_auth: [admin-tokens]\n",
            )
        },
    );
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"config_version: 1
listen: "127.0.0.1:{data}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test listener" }}
admin_listen: "127.0.0.1:{admin}"
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test admin listener" }}
store: {{ module: memory }}
{operator}auth:
{chain}{admin_auth}{routing}{extra}"#
        ),
    )
    .expect("config.yaml");
}

/// An OpenAI-shaped upstream on a loopback TLS socket (its own private CA, a leaf for `127.0.0.1`) that answers
/// every chat call. A chat body carries no JSON-RPC `method`, so every call is counted under `""`.
fn spawn_upstream() -> upstream::Responder {
    let body = busbar_contract::json::json!({
        "id": "chatcmpl-min3",
        "object": "chat.completion",
        "created": 0,
        "model": MODEL,
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": "served" },
            "finish_reason": "stop",
        }],
        "usage": { "prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2 },
    });
    let body = busbar_contract::json::parse_foreign(
        &busbar_contract::json::to_vec(&body).expect("the answer is JSON"),
    )
    .expect("the answer reads as the responder's body");
    upstream::Responder::start_tls(BTreeMap::from([(
        String::new(),
        upstream::Answer::Http { status: 200, body },
    )]))
}

/// The chat calls the upstream received.
fn chat_calls(upstream: &upstream::Responder) -> usize {
    upstream.received().get("").copied().unwrap_or(0)
}

/// One HTTP/1.1 exchange: the status and the body text.
fn exchange(port: u16, method: &str, path: &str, headers: &str, body: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to busbar");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("read timeout");
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{headers}Content-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).expect("write the head");
    stream.write_all(body).expect("write the body");
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let chunked = head.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.trim().eq_ignore_ascii_case("chunked")
        })
    });
    let body = if chunked {
        dechunk(body)
    } else {
        body.to_owned()
    };
    (status, body)
}

/// A chunked body's payload (RFC 9112 §7.1): each `<hex size>[;ext]\r\n<data>\r\n` up to the zero-size chunk.
fn dechunk(mut rest: &str) -> String {
    let mut out = String::new();
    while let Some((size, after)) = rest.split_once("\r\n") {
        let size = size.split(';').next().unwrap_or("").trim();
        let Ok(n) = usize::from_str_radix(size, 16) else {
            break;
        };
        if n == 0 || after.len() < n {
            break;
        }
        out.push_str(&after[..n]);
        rest = after[n..].strip_prefix("\r\n").unwrap_or(&after[n..]);
    }
    out
}

/// `/healthz` over HTTP/2 with prior knowledge (no TLS, no upgrade): the status.
fn healthz_over_h2(port: u16) -> Result<u16, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let (mut sender, conn) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(tcp),
        )
        .await
        .map_err(|e| format!("h2 handshake: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = http::Request::get(format!("http://127.0.0.1:{port}/healthz"))
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .map_err(|e| e.to_string())?;
        let response = tokio::time::timeout(Duration::from_secs(10), sender.send_request(request))
            .await
            .map_err(|_| "no h2 answer within 10 s".to_owned())?
            .map_err(|e| format!("h2 request: {e}"))?;
        Ok(response.status().as_u16())
    })
}

fn assert_instance(node: &Node, kind: &str, identity: &str) {
    let (status, body) = node.admin_get(&format!("/kinds/{kind}/instances"));
    assert_eq!(
        status,
        200,
        "the operator reads the {kind} instances: {body}; log:\n{}",
        node.log()
    );
    assert!(
        body.contains(&format!("\"{identity}\"")),
        "the linked {identity} image is an opened {kind} instance: {body}"
    );
}

#[test]
fn the_data_listener_is_served_by_the_linked_http_image_over_http1_and_http2() {
    // `Node::boot` waited for HTTP/1.1 `/healthz`; no provider: only the transport is under test. The operator
    // credential is there because the key chain needs one to mint a key (BUSBAR-3115).
    let node = Node::boot(None, true);
    assert!(
        node.log().contains("busbar listening"),
        "the data listener came up; log:\n{}",
        node.log()
    );
    assert_eq!(
        healthz_over_h2(node.data),
        Ok(200),
        "the data listener answers HTTP/2 with prior knowledge; log:\n{}",
        node.log()
    );
}

/// Boot the configuration written in `dir` and expect it refused: neither listener ever accepts, the process exits
/// unsuccessfully, and no listener came up. The boot log.
fn boot_is_refused(dir: &Path, data: u16, admin: u16) -> String {
    let log = std::fs::File::create(dir.join("out.log")).expect("the boot log");
    let mut process = boot::Reap(
        Command::new(boot::exe())
            .current_dir(dir)
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .stdout(log.try_clone().expect("the boot log"))
            .stderr(log)
            .spawn()
            .expect("boot the default binary"),
    );
    let read_log = || std::fs::read_to_string(dir.join("out.log")).unwrap_or_default();
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        for (port, which) in [(admin, "admin"), (data, "data")] {
            assert!(
                TcpStream::connect(("127.0.0.1", port)).is_err(),
                "the {which} listener accepted a connection on a boot that must be refused; log:\n{}",
                read_log()
            );
        }
        if let Some(status) = process.try_wait().expect("try_wait") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "the boot neither served nor stopped; log:\n{}",
            read_log()
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    let log = read_log();
    let _ = std::fs::remove_dir_all(dir);
    assert!(!status.success(), "the boot is refused; log:\n{log}");
    assert!(
        !log.contains("busbar listening"),
        "no listener came up; log:\n{log}"
    );
    log
}

/// A configuration with no operator credential (no `identity-providers`, no `auth.admin_auth`) and the key chain is
/// refused at boot: nobody could mint a key, so the data plane would refuse every request (BUSBAR-3115), and the admin
/// plane never serves. (Before 2723c6e305 refused the empty chain this default booted with `chain: []` and answered
/// every admin request 401; neither listener now accepts at all.)
#[test]
fn with_no_operator_credential_the_key_chain_is_refused_and_no_listener_accepts() {
    let dir = workdir();
    let (data, admin) = (boot::free_port(), boot::free_port());
    write_configs(&dir, data, admin, None, None, Chain::Keys, "");
    let log = boot_is_refused(&dir, data, admin);
    assert!(
        log.contains("BUSBAR-3115"),
        "the refusal says no admin credential can mint a key; log:\n{log}"
    );
}

#[test]
fn the_admin_listener_is_served_by_the_linked_http_image_and_lists_it_as_a_transport_instance() {
    let node = Node::boot(None, true);
    assert!(
        boot::log_shows_data_and_admin_listening(&node.log()),
        "both listeners came up; log:\n{}",
        node.log()
    );
    let (wrong, _) = exchange(
        node.admin,
        "GET",
        "/api/v1/admin/openapi.json",
        "Authorization: Bearer not-the-operator-token\r\n",
        b"",
    );
    assert_eq!(
        wrong,
        401,
        "another token is refused on the admin listener; log:\n{}",
        node.log()
    );
    assert_instance(&node, "transport", "busbar-transport-http");
}

#[test]
fn the_linked_webrtc_image_is_an_opened_transport_instance() {
    let node = Node::boot(None, true);
    assert_instance(&node, "transport", "busbar-transport-webrtc");
    assert_instance(&node, "transport", "busbar-transport-ws");
    assert_instance(&node, "transport", "busbar-transport-grpc");
}

#[test]
fn a_provider_call_dials_out_through_the_linked_http_image_and_the_memory_store_records_it() {
    let upstream = spawn_upstream();
    let node = Node::boot(Some(&upstream), true);
    assert_instance(&node, "store", "busbar-store-memory");
    let key = node.mint("min3-provider-call", None);
    let (status, body) = exchange(
        node.data,
        "POST",
        "/v1/chat/completions",
        &format!("Authorization: Bearer {key}\r\n"),
        format!(r#"{{"model":"{MODEL}","messages":[{{"role":"user","content":"ping"}}]}}"#)
            .as_bytes(),
    );
    assert_eq!(
        status,
        200,
        "the chat call is served: {body}; log:\n{}",
        node.log()
    );
    assert!(body.contains("served"), "the upstream's answer: {body}");
    assert_eq!(
        chat_calls(&upstream),
        1,
        "exactly one dial reached the upstream"
    );
    // Usage is filed write-behind, one group commit per `advanced.usage_flush_interval_ms`
    // (docs/configuration.md): wait until the read files the one served request, then hold it to
    // the model. The wait is e2e_support's `WAIT` (20 s).
    let deadline = Instant::now() + Duration::from_secs(20);
    let usage = loop {
        let (status, usage) = node.admin_get("/usage");
        assert_eq!(status, 200, "the operator reads usage: {usage}");
        let read = busbar_contract::json::parse_value(usage.as_bytes())
            .unwrap_or_else(|e| panic!("usage JSON ({e}): {usage}"));
        if read["total"]["requests"] == 1 {
            break usage;
        }
        assert!(
            Instant::now() < deadline,
            "the memory store never filed the served call: {usage}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(
        usage.contains(MODEL),
        "the memory store recorded the call under its model: {usage}"
    );
}

/// E5's order on the real binary: the operator credential's native admin-tokens instance is opened before the admin
/// chain installs, and the chain installs before any listener binds. A credential whose instance cannot open (a blank
/// 1.5 `token`, which the plugin refuses at open) stops the boot with neither listener having accepted a connection, so
/// no admin request is judged while the instance is unopened.
#[test]
fn an_operator_credential_that_cannot_open_stops_the_boot_before_any_listener_accepts() {
    let dir = workdir();
    let (data, admin) = (boot::free_port(), boot::free_port());
    write_configs(
        &dir,
        data,
        admin,
        Some("{ token: \"\" }"),
        None,
        Chain::Keys,
        "",
    );
    let log = boot_is_refused(&dir, data, admin);
    assert!(
        log.contains("serving auth"),
        "the boot stops at the operator instance's open, before listener assembly; log:\n{log}"
    );
}

/// `auth.chain: []` names no verifier, so nobody could be admitted: the engine refuses the boot (BUSBAR-9007,
/// 2723c6e305) and no listener ever accepts. The boot test's own configuration therefore carries the key verifier.
#[test]
fn an_empty_data_chain_is_refused_at_boot_before_any_listener_accepts() {
    let dir = workdir();
    let (data, admin) = (boot::free_port(), boot::free_port());
    // With the operator credential, so the refusal is the empty chain's and no other.
    let digest = busbar_contract::redacted::sha256_hex(ADMIN_TOKEN.as_bytes());
    let settings = format!("{{ sha256: \"{digest}\" }}");
    write_configs(&dir, data, admin, Some(&settings), None, Chain::Empty, "");
    let log = boot_is_refused(&dir, data, admin);
    assert!(
        log.contains("auth.chain is empty: no verifier"),
        "the refusal names the empty chain (BUSBAR-9007); log:\n{log}"
    );
}

/// `mcp: { canonical_uri }` naming no issuer boots: a plane carries no auth policy (owner directive ANON-PLANES; auth
/// is core's), and RFC 9728 makes `authorization_servers` OPTIONAL. The node serves, and the plane's old refusal is
/// nowhere in its log. The documented full block boots too (below).
#[test]
fn an_mcp_block_with_a_canonical_uri_and_no_issuer_boots() {
    let dir = workdir();
    let (data, admin) = (boot::free_port(), boot::free_port());
    let digest = busbar_contract::redacted::sha256_hex(ADMIN_TOKEN.as_bytes());
    let settings = format!("{{ sha256: \"{digest}\" }}");
    let sections = format!(
        "public_url: \"http://127.0.0.1:{data}\"\ntools:\n  format: 2\n  canonical_uri: \"{}\"\n",
        mcp_audience(data)
    );
    write_configs(
        &dir,
        data,
        admin,
        Some(&settings),
        None,
        Chain::Keys,
        &sections,
    );
    let log = std::fs::File::create(dir.join("out.log")).expect("the boot log");
    let process = boot::Reap(
        Command::new(boot::exe())
            .current_dir(&dir)
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .env("MOCK_KEY", "mock-upstream-key")
            .stdout(log.try_clone().expect("the boot log"))
            .stderr(log)
            .spawn()
            .expect("boot the default binary"),
    );
    let mut node = Node {
        process,
        dir,
        data,
        admin,
    };
    node.wait_ready();
    assert!(
        !node.log().contains("must list at least one issuer"),
        "no plane refuses a block naming no issuer; log:\n{}",
        node.log()
    );
}

/// The documented `mcp: { canonical_uri }` is accepted and is the MCP plane's audience (RFC 8707): a key minted for
/// exactly that audience is admitted at `/mcp` (the plane answers `initialize`); a key minted for another resource,
/// and a key bound to no audience, are refused there with the one unverified answer (401).
#[test]
fn the_documented_mcp_canonical_uri_is_the_planes_audience_and_binds_it() {
    // A route is mounted only where a configured model routes to its plane: the audience is judged on a mounted /mcp.
    let upstream = spawn_upstream();
    let node = Node::boot_with_planes(Some(&upstream), true, true);
    let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"min3-audience","version":"1"}}}"#;
    let post = |token: &str| {
        exchange(
            node.data,
            "POST",
            "/mcp",
            &format!(
                "Authorization: Bearer {token}\r\nAccept: application/json, text/event-stream\r\n"
            ),
            initialize.as_bytes(),
        )
    };
    let bound = node.mint("min3-mcp-bound", Some(&mcp_audience(node.data)));
    let (status, body) = post(&bound);
    assert!(
        (200..300).contains(&status),
        "a key minted for the configured canonical_uri is admitted at /mcp ({status} {body}); log:\n{}",
        node.log()
    );
    let foreign = node.mint(
        "min3-mcp-foreign",
        Some(&format!("http://127.0.0.1:{}/mcp-staging", node.data)),
    );
    let (status, body) = post(&foreign);
    assert_eq!(
        status, 401,
        "a key minted for another resource is refused at /mcp: {body}"
    );
    let unbound = node.mint("min3-mcp-unbound", None);
    let (status, body) = post(&unbound);
    assert_eq!(
        status, 401,
        "a key bound to no audience is refused at /mcp: {body}"
    );
}

/// The first boot reaches every linked plane: one request per plane (llm, mcp, a2a, decisions, streaming) carrying the
/// operator-minted key. Each is admitted and answered by its plane, or its route is refused at boot with a stated
/// reason (an "is not served" line naming the route in the boot log). A refused plane answer carries its reason.
#[test]
fn each_linked_plane_answers_one_keyed_request_or_states_its_refusal() {
    let upstream = spawn_upstream();
    let node = Node::boot_with_planes(Some(&upstream), true, true);
    let key = node.mint("min3-planes", None);
    let mcp_key = node.mint("min3-planes-mcp", Some(&mcp_audience(node.data)));
    let chat = format!(r#"{{"model":"{MODEL}","messages":[{{"role":"user","content":"ping"}}]}}"#);
    let decide = format!(r#"{{"model":"{MODEL}","state":{{"amount":7}}}}"#);
    let mint_session = format!(r#"{{"session":{{"type":"realtime","model":"{MODEL}"}}}}"#);
    // A2A states its mount, so it is one protected resource too: its audience is `<public_url>/a2a` (RFC 8707),
    // and a key bound to none is refused there as at MCP.
    let a2a_key = node.mint(
        "min3-planes-a2a",
        Some(&format!("http://127.0.0.1:{}/a2a", node.data)),
    );
    let (key, mcp_key, a2a_key) = (key.as_str(), mcp_key.as_str(), a2a_key.as_str());
    let planes: [(&str, &str, &str, &str, String); 5] = [
        ("llm", "/v1/chat/completions", key, "", chat),
        (
            "mcp",
            "/mcp",
            mcp_key,
            "Accept: application/json, text/event-stream\r\n",
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"min3-planes","version":"1"}}}"#.to_owned(),
        ),
        (
            "a2a",
            "/a2a",
            a2a_key,
            "",
            r#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"hi"}],"messageId":"m1"}}}"#.to_owned(),
        ),
        ("decisions", "/v1/systemone", key, "", decide),
        ("streaming", "/v1/realtime/client_secrets", key, "", mint_session),
    ];
    // The statuses admission answers: an admitted request is none of them.
    const ADMISSION: [u16; 5] = [401, 403, 404, 405, 413];
    let mut answers = Vec::new();
    let mut failures = Vec::new();
    for (plane, path, token, headers, body) in &planes {
        let (status, text) = exchange(
            node.data,
            "POST",
            path,
            &format!("Authorization: Bearer {token}\r\n{headers}"),
            body.as_bytes(),
        );
        let log = node.log();
        let refused_at_boot = log
            .lines()
            .find(|line| line.contains("is not served") && line.contains(path))
            .map(str::to_owned);
        let short: String = text.chars().take(300).collect();
        answers.push(format!("{plane} POST {path}: {status} {short}"));
        let admitted = status != 0 && !ADMISSION.contains(&status);
        let stated = admitted && ((200..300).contains(&status) || !text.trim().is_empty());
        if !(stated || refused_at_boot.is_some()) {
            failures.push(format!(
                "{plane} POST {path}: {status} is neither a plane's answer nor a stated refusal: {short}"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{}\nanswers:\n{}\nlog:\n{}",
        failures.join("\n"),
        answers.join("\n"),
        node.log()
    );
}
