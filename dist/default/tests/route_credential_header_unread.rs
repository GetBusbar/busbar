// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A PLANE ROUTE NO OPENED AUTH INSTANCE CAN JUDGE IS NOT MOUNTED, AND THE BOOT GOES ON (engine owner's ruling on
//! IF §12.11 "Route credential header": migrate, never refuse). plane-streaming's `/twilio/{call_id}` is a signed
//! route (caller class CALLER_SIGNED, no credential header of its own: D6, spec/ARCH-PLAN.md), and the default
//! configuration binds it to no auth instance (`routes.5.auth_instances`), so the default binary boots, logs one line
//! naming the route and the binding it lacks, and answers a request to that route with the very bytes it answers a
//! request to no route at all: nothing tells an unauthenticated caller the route exists, and nothing reaches the
//! plane.

#![cfg(unix)]

#[path = "common/boot.rs"]
mod boot;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

const PLANE_SECTIONS: &str = include_str!("fixtures/law7_plane_sections.yaml");

/// The unbound-signed-route line (min3_listener_plan::signed_unbound_line): the reason in the admission
/// table's words (TABLE-47), then the binding the route lacks.
const LINE: &str = "route 'streaming/5' (/twilio/{call_id}) is not served: no signature verifier is configured \
                    for this route (a signed route is served only once `routes.5.auth_instances` in its \
                    plane's section binds it to its auth instances)";

struct Node {
    process: boot::Reap,
    dir: PathBuf,
    data: u16,
}

impl Node {
    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("out.log")).unwrap_or_default()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The default configuration on loopback: listeners, the memory store, no auth instance.
fn boot_default() -> Node {
    boot_with("")
}

/// The default configuration plus an operator: the admin listener behind the linked admin-tokens
/// image, and still no instance that reads `x-twilio-signature`.
fn boot_with_operator() -> Node {
    let digest = busbar_contract::redacted::sha256_hex(b"route-cred-operator-token");
    boot_with(&format!(
        "identity-providers:\n  admin-tokens: {{ module: admin-tokens, settings: {{ sha256: \"{digest}\" }} }}\n"
    ))
}

fn boot_with(operator: &str) -> Node {
    let dir = std::env::temp_dir().join(format!("busbar-route-cred-unread-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the test's work directory");
    let (data, admin) = (boot::free_port(), boot::free_port());
    // LAW 7: a plane whose section is absent opens no instance, so the routes under test (streaming/5,
    // llm/7) exist only when the document states those planes: the streaming sections from the shared
    // fixture and an llm `pools:` section over one keyless mock provider. The shared fixture's
    // streams member has its own realtime provider; its unused agent still needs a valid URL.
    let agent_port = boot::free_port();
    let planes = PLANE_SECTIONS
        .replace("{data_port}", &data.to_string())
        .replace("{admin_port}", &admin.to_string())
        .replace("{agent_port}", &agent_port.to_string());
    std::fs::write(
        dir.join("providers.yaml"),
        "mock:\n  protocol: openai\n  base_url: \"http://127.0.0.1:9\"\n  error_map: {}\n\
         decide:\n  protocol: jev\n  base_url: \"http://127.0.0.1:9\"\n\
         nano:\n  protocol: nanojev\n  base_url: \"http://127.0.0.1:9\"\n\
         rt:\n  protocol: openai_realtime\n  base_url: \"http://127.0.0.1:9\"\n",
    )
    .expect("providers.yaml");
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
  chain: [anonymous]
  role_bindings:
    anonymous:
      "*": {{ allowed_pools: ["*"] }}
{admin_auth}providers:
  mock:
    api_key: none
  decide:
    api_key: none
    auth: bearer
  nano:
    api_key: none
    auth: bearer
  rt:
    api_key: none
    auth: bearer
pools:
  models:
    test-model:
      provider: mock
  insecure_transport: {{ accept: plaintext, reason: "loopback test upstream" }}
  e2e:
    members:
      - {{ model: test-model }}
{planes}"#,
            admin_auth = if operator.is_empty() {
                ""
            } else {
                "  admin_auth: [admin-tokens]\n"
            }
        ),
    )
    .expect("config.yaml");
    let log = std::fs::File::create(dir.join("out.log")).expect("the boot log");
    let process = boot::Reap(
        Command::new(boot::exe())
            .current_dir(&dir)
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .stdout(log.try_clone().expect("the boot log"))
            .stderr(log)
            .spawn()
            .expect("boot the default binary"),
    );
    let mut node = Node { process, dir, data };
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = node.process.try_wait().expect("try_wait") {
            panic!(
                "the default binary exited before serving ({status:?}); log:\n{}",
                node.log()
            );
        }
        assert!(
            Instant::now() < deadline,
            "/healthz never answered on the data listener; log:\n{}",
            node.log()
        );
        if boot::healthz_answers(node.data) {
            return node;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// One GET with `headers`: the raw response bytes.
fn get(port: u16, path: &str, headers: &str) -> String {
    send(port, "GET", path, headers)
}

/// One bodiless request with `headers`: the raw response bytes.
fn send(port: u16, method: &str, path: &str, headers: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to busbar");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("read timeout");
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{headers}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).expect("write the head");
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    String::from_utf8_lossy(&raw).into_owned()
}

/// The status line and body of a response, without the headers that differ per response (date).
fn status_and_body(raw: &str) -> (String, String) {
    let status = raw.lines().next().unwrap_or_default().to_owned();
    let body = raw
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, body)| body.to_owned());
    (status, body)
}

#[test]
fn the_default_configuration_boots_with_the_unread_route_unmounted_and_says_so() {
    let node = boot_default();
    let log = node.log();
    assert_eq!(
        log.matches(LINE).count(),
        1,
        "one line names the route and its header; log:\n{log}"
    );
    let twilio = get(
        node.data,
        "/twilio/CA123",
        "Connection: Upgrade\r\nUpgrade: websocket\r\nX-Twilio-Signature: c2lnbmF0dXJl\r\n",
    );
    let nowhere = get(node.data, "/no/such/route", "");
    let (twilio, nowhere) = (status_and_body(&twilio), status_and_body(&nowhere));
    assert!(twilio.0.contains(" 404 "), "{twilio:?}");
    assert_eq!(
        twilio, nowhere,
        "the unmounted route answers exactly as no route does"
    );
}

/// BEHAVIOUR CHANGE (1.6.0, E01: D_ROUTE_CRED_HEADER retires; docs/migration-1.6.md): a route's own
/// credential header no longer chooses its verifiers. plane-llm's Bedrock route (`authorization`, where
/// SigV4 arrives) is a credential-holder route like any other: unbound
/// (`pools.routes.<id>.auth_instances`), it runs the operator's data chain. Under the operator-chosen
/// `auth.chain: [anonymous]` it is therefore mounted and served to the anonymous caller (before: not
/// mounted, the 404 of no route). No "not served" line names it, and the plane answers the request.
#[test]
fn a_route_header_alone_leaves_the_route_on_the_data_chain() {
    let node = boot_default();
    let log = node.log();
    assert!(
        !log.contains("route 'llm/7' is not served"),
        "the Bedrock route is mounted on the data chain; log:\n{log}"
    );
    let data = send(
        node.data,
        "POST",
        "/model/anthropic.claude-v2/invoke",
        "Authorization: AWS4-HMAC-SHA256 Credential=x\r\n",
    );
    let nowhere = send(node.data, "POST", "/no/such/route", "");
    let (data, nowhere) = (status_and_body(&data), status_and_body(&nowhere));
    assert_ne!(
        data, nowhere,
        "the plane answers the Bedrock route; it is not the answer of no route; log:\n{log}"
    );
}

/// With an operator configured (admin-tokens) and still no instance that reads the Twilio header,
/// `streaming/5` is unmounted and the boot goes on.
#[test]
fn with_an_operator_but_no_twilio_instance_the_twilio_route_is_unmounted() {
    let node = boot_with_operator();
    let log = node.log();
    assert_eq!(log.matches(LINE).count(), 1, "log:\n{log}");
    let twilio = status_and_body(&get(
        node.data,
        "/twilio/CA123",
        "Connection: Upgrade\r\nUpgrade: websocket\r\nX-Twilio-Signature: c2lnbmF0dXJl\r\n",
    ));
    let nowhere = status_and_body(&get(node.data, "/no/such/route", ""));
    assert!(twilio.0.contains(" 404 "), "{twilio:?}");
    assert_eq!(twilio, nowhere);
    // SECURITY: the operator's admin token, presented on the data route whose header admin-tokens
    // reads (plane-llm's Bedrock route, `authorization`), is answered exactly as no route is.
    let bedrock = status_and_body(&send(
        node.data,
        "POST",
        "/model/anthropic.claude-v2/invoke",
        "Authorization: Bearer route-cred-operator-token\r\n",
    ));
    let nowhere = status_and_body(&send(node.data, "POST", "/no/such/route", ""));
    assert_eq!(
        bedrock, nowhere,
        "an admin token never reaches a data route; log:\n{log}"
    );
}
