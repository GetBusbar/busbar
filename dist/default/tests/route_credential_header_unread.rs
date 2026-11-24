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
    // SECURITY: the operator's admin token, presented on plane-llm's Bedrock route, is judged by the
    // data chain like any other foreign bearer: admin-tokens is no data-chain reader (route_readers
    // filters it), so it opens nothing an unknown bearer does not, and it is never echoed.
    // BEHAVIOUR CHANGE (1.6.0): before, this route was unmounted under `[anonymous]` and the token got
    // the no-route answer; now the route is served on the operator-chosen anonymous chain, so the
    // assertion is "answered as `Bearer not-a-token` is", not "answered as no route is".
    let bedrock = status_and_body(&send(
        node.data,
        "POST",
        "/model/anthropic.claude-v2/invoke",
        "Authorization: Bearer route-cred-operator-token\r\n",
    ));
    let foreign = status_and_body(&send(
        node.data,
        "POST",
        "/model/anthropic.claude-v2/invoke",
        "Authorization: Bearer not-a-token\r\n",
    ));
    assert_eq!(
        bedrock.0, foreign.0,
        "an admin token on a data route is answered as a foreign bearer is; log:\n{log}"
    );
    assert!(
        !bedrock.1.contains("route-cred-operator-token"),
        "the reply never carries the admin token: {bedrock:?}"
    );
    assert!(
        !node.log().contains("route-cred-operator-token"),
        "the log never carries the admin token"
    );
}

/// The Bedrock routes with their verifier chosen by configuration, not by a header: plane-llm's
/// Bedrock routes are credential-holder routes on the data chain (1.6.0), and an operator who wants
/// SigV4 on them binds the `sigv4` instance to them (`pools.routes.<id>.auth_instances`) or names it
/// in `auth.chain`. Either way the signature is verified, and nothing unsigned reaches the upstream.
#[cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]
mod common;
#[cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]
mod e2e_support;

#[cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]
mod bedrock_bound {
    use std::time::{SystemTime, UNIX_EPOCH};

    use busbar_contract::json::json;

    use super::e2e_support::{
        bearer, chat_answer, mint_aws, send, sigv4_headers, Deployment, Node, Reply, Scripted,
        SigV4,
    };

    const BODY: &str = r#"{"messages":[{"role":"user","content":[{"text":"hi"}]}]}"#;
    /// The same body with one byte changed (`hi` -> `ho`): same length, other signature.
    const TAMPERED: &str = r#"{"messages":[{"role":"user","content":[{"text":"ho"}]}]}"#;
    /// plane-llm route 28.
    const CONVERSE: &str = "/model/test-model/converse";
    /// plane-llm route 29.
    const CONVERSE_STREAM: &str = "/model/test-model/converse-stream";

    fn node(tag: &str, upstream: &Scripted, chain: &str, routes: &str) -> Node {
        Deployment::new(tag)
            .keyless_provider("mock", "openai", &upstream.url(""))
            .section(&format!(
                "pools:\n  models:\n    test-model:\n      provider: mock\n  \
                 insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
                 e2e:\n    members:\n      - {{ model: test-model }}\n{routes}"
            ))
            .identity("aws", "{ module: sigv4, issued_kinds: [sigv4] }")
            .chain(chain)
            // DIAGNOSTIC (ENGINE-DOUBLE-DISPATCH): the kernel's walk and egress at debug, so a
            // failing case's log shows why one request reached the upstream more than once.
            .section("log: \"info,busbar_kernel=debug,busbar_kernel_egress=debug\"\n")
            .boot()
    }

    /// One SigV4 signer for a freshly minted AWS credential of `node`.
    fn signer(node: &Node, name: &str) -> SigV4 {
        let (_, akid, secret) = mint_aws(node, name, ("allowed_pools", json!(["*"])))
            .unwrap_or_else(|why| panic!("{why}\nlog:\n{}", node.log()));
        SigV4 {
            akid,
            secret,
            region: "us-east-1".to_owned(),
            service: "bedrock".to_owned(),
        }
    }

    /// POST `body` to `path`, signed over `signed_body` (None: unsigned), plus `extra` headers.
    fn post(
        node: &Node,
        path: &str,
        signer: Option<&SigV4>,
        signed_body: &str,
        body: &str,
        extra: &[(&str, &str)],
    ) -> Reply {
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let signed = signer.map_or_else(Vec::new, |signer| {
            sigv4_headers(
                signer,
                "POST",
                &format!("127.0.0.1:{}", node.data),
                path,
                "",
                signed_body.as_bytes(),
                epoch,
            )
        });
        let mut headers: Vec<(&str, &str)> = vec![("Content-Type", "application/json")];
        headers.extend(signed.iter().map(|(n, v)| (n.as_str(), v.as_str())));
        headers.extend_from_slice(extra);
        send(node.data, "POST", path, &headers, body.as_bytes())
    }

    fn refused(reply: &Reply) -> bool {
        matches!(reply.status, 401 | 403)
    }

    /// Under `auth.chain: [anonymous]`, the `sigv4` instance bound to routes 28 and 29
    /// (`pools.routes.<id>.auth_instances: [aws]`) verifies the signature there: a signed request is
    /// admitted and reaches the upstream; an unsigned one, a tampered body, a malformed signature and
    /// a Bearer key (`keys` is not bound) are refused and reach nothing. The anonymous data chain does
    /// not apply to a bound route.
    #[test]
    fn a_bound_sigv4_instance_verifies_the_bedrock_routes_under_an_anonymous_chain() {
        let upstream = Scripted::start(200, &chat_answer(1, 1));
        let node = node(
            "bedrock-sigv4-bound",
            &upstream,
            "[anonymous]",
            "  routes:\n    \"28\": { auth_instances: [aws] }\n    \"29\": { auth_instances: [aws] }\n",
        );
        let signer = signer(&node, "bedrock-sigv4-bound");

        let mut reached = 0;
        for path in [CONVERSE, CONVERSE_STREAM] {
            let reply = post(&node, path, Some(&signer), BODY, BODY, &[]);
            reached += 1;
            assert!(
                reply.admitted() && upstream.posts("") == reached,
                "a SigV4-signed request on {path} with `aws` bound must be admitted and reach the \
                 upstream, got {} ({} upstream requests): {}\nlog:\n{}",
                reply.status,
                upstream.posts(""),
                reply.text(),
                node.log()
            );
        }

        // SECURITY: each of these is refused on both bound routes and reaches nothing.
        let key = node
            .mint(&json!({ "name": "bedrock-bound-bearer", "allowed_pools": ["*"] }))
            .token;
        let key = bearer(&key);
        let malformed = "AWS4-HMAC-SHA256 Credential=x";
        for path in [CONVERSE, CONVERSE_STREAM] {
            for (what, reply) in [
                (
                    "an unsigned request",
                    post(&node, path, None, BODY, BODY, &[]),
                ),
                (
                    "a body changed after signing",
                    post(&node, path, Some(&signer), BODY, TAMPERED, &[]),
                ),
                (
                    "a malformed signature",
                    post(
                        &node,
                        path,
                        None,
                        BODY,
                        BODY,
                        &[("Authorization", malformed)],
                    ),
                ),
                (
                    "a Bearer key (`keys` is not bound)",
                    post(
                        &node,
                        path,
                        None,
                        BODY,
                        BODY,
                        &[("Authorization", key.as_str())],
                    ),
                ),
            ] {
                assert!(
                    refused(&reply),
                    "{what} on {path} must be refused (401/403), got {}: {}\nlog:\n{}",
                    reply.status,
                    reply.text(),
                    node.log()
                );
            }
        }
        assert_eq!(
            upstream.posts(""),
            reached,
            "a refused request must never reach the upstream"
        );
    }

    /// Unbound, the Bedrock routes run the data chain: under `[keys, aws]` the `sigv4` member
    /// verifies a signed request and `keys` admits a Bearer key (as 1.5.5), while an unsigned
    /// request and a tampered body are refused and reach nothing.
    #[test]
    fn the_keys_then_aws_data_chain_verifies_sigv4_and_admits_a_bearer_key() {
        let upstream = Scripted::start(200, &chat_answer(1, 1));
        let node = node("bedrock-sigv4-chain", &upstream, "[keys, aws]", "");
        let signer = signer(&node, "bedrock-sigv4-chain");
        let key = node
            .mint(&json!({ "name": "bedrock-chain-bearer", "allowed_pools": ["*"] }))
            .token;
        let key = bearer(&key);

        let unsigned: &[(&str, &str)] = &[];
        let bearer_header: &[(&str, &str)] = &[("Authorization", key.as_str())];
        let mut reached = 0;
        for path in [CONVERSE, CONVERSE_STREAM] {
            // Each admitted request is sent in its own step, so the upstream count checked after it
            // covers exactly the requests sent so far.
            for (what, signed_by, extra) in [
                ("a SigV4-signed request", Some(&signer), unsigned),
                ("a Bearer key", None, bearer_header),
            ] {
                let reply = post(&node, path, signed_by, BODY, BODY, extra);
                reached += 1;
                assert!(
                    reply.admitted() && upstream.posts("") == reached,
                    "{what} on {path} under [keys, aws] must be admitted and reach the upstream, \
                     got {} ({} upstream requests): {}\nupstream request heads:\n{}\nlog:\n{}",
                    reply.status,
                    upstream.posts(""),
                    reply.text(),
                    upstream.post_heads("").join("\n---\n"),
                    node.log()
                );
            }
            for (what, reply) in [
                (
                    "an unsigned request",
                    post(&node, path, None, BODY, BODY, &[]),
                ),
                (
                    "a body changed after signing",
                    post(&node, path, Some(&signer), BODY, TAMPERED, &[]),
                ),
            ] {
                assert!(
                    refused(&reply),
                    "{what} on {path} under [keys, aws] must be refused (401/403), got {}: {}",
                    reply.status,
                    reply.text()
                );
            }
        }
        assert_eq!(
            upstream.posts(""),
            reached,
            "a refused request must never reach the upstream"
        );
    }
}
