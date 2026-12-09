// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OAUTH-CORE S14 on the real binary: the issuer of core credentials is a core service, always
//! present, with no enable switch. A deployment with `public_url`, a store and the chain `[keys]`
//! is its own authorization server; the optional top-level `issuer:` block (DESIGN-REFINE R22)
//! only states its settings.
//!
//! The deployment protects two resources, one per plane instance: the llm plane's chat route bound
//! to audience A (`pools.routes.2.audience`) and the MCP plane's `/mcp` route bound to audience B
//! (`tools.routes.2.audience`). The issuer's scopes reach Approve through
//! `auth.role_bindings.issuer`, the reserved provider name (R22), bound here to the group
//! `issued`.
//!
//! 1. With the block granting the scope: the RFC 8414 metadata names `public_url` as the issuer; a
//!    client registers, sends the operator's browser through `/authorize` with PKCE S256 for
//!    resource A, the operator approves on the ADMIN listener's consent page, and the code is
//!    exchanged at `/token`. The token is served on A, and the unit's record names the client
//!    through `minted_via` and charges the binding's group. On B, which it was not granted for, it
//!    is the one 401. Revoked, it is the one 401 on A.
//! 2. The same deployment without `public_url` boots, and every issuer path answers as no route.
//! 3. With no block at all, the flow still completes, for a token holding no scope: it
//!    authenticates on A and is refused at Approve (403), never at Authenticate (401).
//!
//! Every fact here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(all(linked_section_pools, linked_section_tools))]

use crate::common;
use crate::e2e_support;

use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _, Value};
use common::chat_spend::{Gateway, ADMIN_TOKEN};
use e2e_support::{bearer, chat_answer, send, Reply, Scripted, CHAT, WAIT};

const METADATA: &str = "/.well-known/oauth-authorization-server";
/// The scope the block grants and the binding maps, and the group the binding charges.
const SCOPE: &str = "read";
const GROUP: &str = "issued";
/// The client's redirect: never dialled, the code is read off the issuer's redirect to it.
const REDIRECT_URI: &str = "http://127.0.0.1:9999/cb";
const STATE: &str = "s1";
/// RFC 7636 Appendix B: the verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// The llm plane's chat route (`/v1/chat/completions`), the route bound to audience A.
const CHAT_ROUTE: u32 = 2;
/// The MCP plane's `/mcp` route, the route bound to audience B.
const MCP_ROUTE: u32 = 2;
const INITIALIZE: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}"#;

/// What one deployment writes beyond the fixed part.
struct Shape {
    public_url: bool,
    /// The top-level `issuer:` block as flow YAML, or none.
    block: Option<&'static str>,
}

/// A booted node, its directory removed (and its log printed on a failure) when dropped.
struct Node {
    gateway: Gateway,
    dir: PathBuf,
    _upstream: Scripted,
}

impl Drop for Node {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("--- the node's log:\n{}", self.gateway.log());
        }
        let _ = self.gateway.child.kill();
        let _ = self.gateway.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Node {
    fn data(&self) -> u16 {
        self.gateway.data
    }

    fn admin(&self) -> u16 {
        self.gateway.admin
    }

    fn origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.data())
    }

    fn admin_origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.admin())
    }

    /// Resource A: the llm plane's chat route.
    fn audience_a(&self) -> String {
        format!("{}/llm", self.origin())
    }

    /// Resource B: the MCP plane.
    fn audience_b(&self) -> String {
        format!("{}/mcp", self.origin())
    }

    /// One operator request on the admin listener.
    fn operator(&self, method: &str, path: &str) -> Reply {
        let authorization = bearer(ADMIN_TOKEN);
        send(
            self.admin(),
            method,
            path,
            &[("Authorization", authorization.as_str())],
            b"",
        )
    }

    /// One chat request on route A with `token`.
    fn chat(&self, token: &str) -> Reply {
        let authorization = bearer(token);
        send(
            self.data(),
            "POST",
            "/v1/chat/completions",
            &[
                ("Authorization", authorization.as_str()),
                ("Content-Type", "application/json"),
            ],
            CHAT,
        )
    }

    /// One MCP `initialize` on route B with `token`.
    fn mcp(&self, token: &str) -> Reply {
        let authorization = bearer(token);
        send(
            self.data(),
            "POST",
            "/mcp",
            &[
                ("Authorization", authorization.as_str()),
                ("Content-Type", "application/json"),
                ("Accept", "application/json, text/event-stream"),
            ],
            INITIALIZE,
        )
    }

    /// The node's unit records once there is at least one.
    fn records(&self) -> Vec<Value> {
        let deadline = Instant::now() + WAIT;
        loop {
            let reply = self.operator("GET", "/api/v1/admin/records?limit=1000");
            assert_eq!(reply.status, 200, "the records read: {}", reply.text());
            let page = reply.json();
            let items = page["items"]
                .as_array()
                .unwrap_or_else(|| panic!("a records page has items: {}", reply.text()));
            if !items.is_empty() {
                return items.iter().cloned().collect();
            }
            assert!(Instant::now() < deadline, "no unit was ever sealed");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn workdir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-e2e-issuer-always-on-{}-{tag}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// The deployment: listeners, the memory store, the operator's admin token, the chain `[keys]`, the
/// issuer's scope bound to a group, the llm plane over one keyless loopback provider with its chat
/// route bound to A, and the MCP plane bound to B.
fn document(data: u16, admin: u16, signing: &std::path::Path, shape: &Shape) -> String {
    let public_url = if shape.public_url {
        format!("public_url: \"http://127.0.0.1:{data}\"\n")
    } else {
        String::new()
    };
    let block = shape
        .block
        .map_or_else(String::new, |block| format!("issuer: {block}\n"));
    format!(
        r#"config_version: 1
listen: "127.0.0.1:{data}"
admin_listen: "127.0.0.1:{admin}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_require_mtls: false
store: {{ module: memory }}
{public_url}identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{admin_sha256}" }}
auth:
  chain: [keys]
  signing_key: {{ file: "{signing}" }}
  admin_auth: [admin-tokens]
  role_bindings:
    issuer:
      {SCOPE}: {{ allowed_pools: [e2e], group: {GROUP} }}
groups:
  {GROUP}:
    limits:
      - {{ requests: 1000, per: minute }}
providers:
  mock:
    api_key: none
    allow_private: true
pools:
  models:
    test-model:
      provider: mock
  e2e:
    members:
      - {{ model: test-model }}
  insecure_transport: {{ accept: plaintext, reason: "loopback scripted upstream" }}
  routes:
    "{CHAT_ROUTE}": {{ audience: "http://127.0.0.1:{data}/llm" }}
tools:
  format: 2
  canonical_uri: "http://127.0.0.1:{data}/mcp"
  routes:
    "{MCP_ROUTE}": {{ audience: "http://127.0.0.1:{data}/mcp" }}
{block}"#,
        admin_sha256 = busbar_contract::redacted::sha256_hex(ADMIN_TOKEN.as_bytes()),
        signing = signing.display(),
    )
}

/// Write the deployment, start the real binary on it and wait until both listeners accept.
fn boot(tag: &str, shape: Shape) -> Node {
    let dir = workdir(tag);
    let upstream = Scripted::start(200, &chat_answer(3, 2));
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    let config = dir.join("config.yaml");
    std::fs::write(&config, document(data, admin, &signing, &shape)).expect("write config.yaml");
    let providers = dir.join("providers.yaml");
    std::fs::write(
        &providers,
        format!(
            "mock:\n  protocol: openai\n  base_url: \"{}\"\n  error_map: {{}}\n",
            upstream.url("")
        ),
    )
    .expect("write providers.yaml");
    let mut gateway = Gateway::spawn(&dir, &config, &providers, data, admin, &[]);
    if let Err(log) = gateway.ready() {
        let _ = std::fs::remove_dir_all(&dir);
        panic!("the deployment boots; log:\n{log}");
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while TcpStream::connect(("127.0.0.1", admin)).is_err() {
        assert!(
            Instant::now() < deadline,
            "the admin listener never accepted; log:\n{}",
            gateway.log()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    Node {
        gateway,
        dir,
        _upstream: upstream,
    }
}

/// RFC 3986 unreserved characters kept, every other byte percent-encoded.
fn encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(byte).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let escaped = (bytes[at] == b'%')
            .then(|| text.get(at + 1..at + 3))
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match escaped {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(if bytes[at] == b'+' { b' ' } else { bytes[at] });
                at += 1;
            }
        }
    }
    String::from_utf8(out).expect("a decoded query value is UTF-8")
}

fn form(fields: &[(&str, &str)]) -> String {
    fields
        .iter()
        .map(|(name, value)| format!("{}={}", encode(name), encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// The decoded value of `name` in `url`'s query.
fn query_param(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| decode(value))
}

/// The `name=value` of every cookie an answer sets.
fn cookies(reply: &Reply) -> Vec<String> {
    reply
        .headers
        .iter()
        .filter(|(name, _)| name == "set-cookie")
        .filter_map(|(_, value)| value.split(';').next())
        .map(|pair| pair.trim().to_owned())
        .collect()
}

/// A redirect's target as `(port, path and query)`, resolved against the listener on `port`.
fn target(reply: &Reply, port: u16) -> (u16, String) {
    let location = reply.header("location").unwrap_or_else(|| {
        panic!(
            "a redirect names its target: {} {}",
            reply.status,
            reply.text()
        )
    });
    if location.starts_with('/') {
        return (port, location.to_owned());
    }
    let rest = location
        .strip_prefix("http://127.0.0.1:")
        .unwrap_or_else(|| panic!("the redirect stays on a loopback listener: {location}"));
    let (port, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    (
        port.parse().expect("the redirect names a port"),
        path.to_owned(),
    )
}

/// The CSRF token the consent form carries.
fn csrf(page: &str) -> String {
    page.split("name=\"csrf_token\" value=\"")
        .nth(1)
        .and_then(|after| after.split('"').next())
        .unwrap_or_else(|| panic!("the consent form carries a CSRF token: {page}"))
        .to_owned()
}

/// The metadata document, served under `public_url` with `public_url` as the issuer.
fn metadata(node: &Node) -> Value {
    let reply = send(node.data(), "GET", METADATA, &[], b"");
    assert_eq!(
        reply.status,
        200,
        "the issuer serves its RFC 8414 metadata: {}",
        reply.text()
    );
    let document = reply.json();
    assert_eq!(
        document["issuer"].as_str(),
        Some(node.origin().as_str()),
        "the issuer is public_url exactly: {document}"
    );
    document
}

/// The path of an endpoint the metadata names on the node's own origin.
fn endpoint(node: &Node, document: &Value, name: &str) -> String {
    let url = document[name]
        .as_str()
        .unwrap_or_else(|| panic!("the metadata names its `{name}`: {document}"));
    url.strip_prefix(&node.origin())
        .unwrap_or_else(|| panic!("`{name}` is on the issuer's own origin: {url}"))
        .to_owned()
}

/// A public client registered at the issuer, asking `scope` when given.
fn register(node: &Node, document: &Value, scope: Option<&str>) -> String {
    let body = match scope {
        None => busbar_contract::json::json!({
            "redirect_uris": [REDIRECT_URI],
            "token_endpoint_auth_method": "none",
            "response_types": ["code"],
            "grant_types": ["authorization_code"],
        }),
        Some(scope) => busbar_contract::json::json!({
            "redirect_uris": [REDIRECT_URI],
            "token_endpoint_auth_method": "none",
            "response_types": ["code"],
            "grant_types": ["authorization_code"],
            "scope": scope,
        }),
    };
    let reply = send(
        node.data(),
        "POST",
        &endpoint(node, document, "registration_endpoint"),
        &[("Content-Type", "application/json")],
        body.to_string().as_bytes(),
    );
    assert_eq!(reply.status, 201, "the client registers: {}", reply.text());
    reply.json()["client_id"]
        .as_str()
        .unwrap_or_else(|| panic!("the registration names the client: {}", reply.text()))
        .to_owned()
}

/// The authorization code flow for resource A, as the client and the operator's browser run it:
/// `/authorize` with PKCE S256, the consent page on the admin listener approved, the way back to
/// `/authorize`, and the code exchanged at `/token`. The access token.
fn authorize(node: &Node, document: &Value, client_id: &str, scope: Option<&str>) -> String {
    let resource = node.audience_a();
    let mut query = vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", REDIRECT_URI),
        ("state", STATE),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
        ("resource", resource.as_str()),
    ];
    if let Some(scope) = scope {
        query.push(("scope", scope));
    }
    let start = format!(
        "{}?{}",
        endpoint(node, document, "authorization_endpoint"),
        form(&query)
    );
    let started = send(node.data(), "GET", &start, &[], b"");
    assert_eq!(
        started.status,
        302,
        "/authorize sends the browser to consent: {}",
        started.text()
    );
    let start_cookies = cookies(&started).join("; ");
    let (consent_port, consent) = target(&started, node.data());
    assert_eq!(
        consent_port,
        node.admin(),
        "the consent page is the ADMIN listener's: {consent}"
    );
    assert!(consent.starts_with("/oauth/consent?"), "{consent}");

    // The operator, signed in on the admin listener, reads the page and approves.
    let authorization = bearer(ADMIN_TOKEN);
    let page = send(
        node.admin(),
        "GET",
        &consent,
        &[("Authorization", authorization.as_str())],
        b"",
    );
    assert_eq!(
        page.status,
        200,
        "the consent page renders: {}",
        page.text()
    );
    assert!(
        page.text().contains(client_id),
        "the consent page names the client: {}",
        page.text()
    );
    let form_cookies = cookies(&page).join("; ");
    let return_to = query_param(&consent, "return").expect("the consent hop names the request");
    let reference = query_param(&consent, "ref").expect("the consent hop names the browser");
    let token = csrf(&page.text());
    let admin_origin = node.admin_origin();
    let approved = send(
        node.admin(),
        "POST",
        "/oauth/consent",
        &[
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Origin", admin_origin.as_str()),
            ("Cookie", form_cookies.as_str()),
        ],
        form(&[
            ("return", return_to.as_str()),
            ("ref", reference.as_str()),
            ("csrf_token", token.as_str()),
            ("answer", "approve"),
        ])
        .as_bytes(),
    );
    assert_eq!(
        approved.status,
        302,
        "the operator's approval redirects back: {}",
        approved.text()
    );

    // The starting browser comes back to /authorize and is sent to the client with the code.
    let (back_port, back) = target(&approved, node.admin());
    assert_eq!(
        back_port,
        node.data(),
        "the way back is the data listener's"
    );
    let redirected = send(
        node.data(),
        "GET",
        &back,
        &[("Cookie", start_cookies.as_str())],
        b"",
    );
    assert_eq!(redirected.status, 302, "{}", redirected.text());
    let location = redirected.header("location").unwrap_or_default().to_owned();
    assert!(
        location.starts_with(REDIRECT_URI),
        "the approved request goes to the client's redirect: {location}"
    );
    assert_eq!(query_param(&location, "state").as_deref(), Some(STATE));
    let code = query_param(&location, "code")
        .unwrap_or_else(|| panic!("the redirect carries a code: {location}"));

    // The client exchanges the code with its PKCE verifier.
    let exchanged = send(
        node.data(),
        "POST",
        &endpoint(node, document, "token_endpoint"),
        &[("Content-Type", "application/x-www-form-urlencoded")],
        form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("client_id", client_id),
            ("code_verifier", VERIFIER),
        ])
        .as_bytes(),
    );
    assert_eq!(
        exchanged.status,
        200,
        "the code is exchanged: {}",
        exchanged.text()
    );
    exchanged.json()["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("/token answers an access token: {}", exchanged.text()))
        .to_owned()
}

/// The one 401 a credential admission refuses.
fn assert_refused(reply: &Reply, what: &str) {
    assert_eq!(
        reply.status,
        401,
        "{what}: answered {} {}",
        reply.status,
        reply.text()
    );
}

#[test]
fn an_issued_token_is_served_on_its_resource_only_and_not_after_revocation() {
    let node = boot(
        "flow",
        Shape {
            public_url: true,
            block: Some("{ default_grant: [read] }"),
        },
    );
    let document = metadata(&node);
    let client_id = register(&node, &document, Some(SCOPE));
    let token = authorize(&node, &document, &client_id, Some(SCOPE));

    // Route A, the resource the token was granted for, serves it.
    let served = node.chat(&token);
    assert_eq!(
        served.status,
        200,
        "the token is served on resource A: {}",
        served.text()
    );
    // The unit's record names the client the token was issued to, and charges the binding's group.
    let records = node.records();
    let record = records
        .iter()
        .find(|record| {
            record
                .get("minted_via")
                .is_some_and(|via| via.to_string().contains(&client_id))
        })
        .unwrap_or_else(|| {
            panic!("a unit record names client `{client_id}` through minted_via: {records:?}")
        });
    assert_eq!(
        record["group"].as_str(),
        Some(GROUP),
        "the issued scope's binding supplies the group: {record}"
    );

    // Route B, bound to another resource, refuses the same token.
    assert_refused(
        &node.mcp(&token),
        &format!("a token for {} on {}", node.audience_a(), node.audience_b()),
    );

    // Revoked, the token is refused on A at the next request.
    let revoked = send(
        node.data(),
        "POST",
        &endpoint(&node, &document, "revocation_endpoint"),
        &[("Content-Type", "application/x-www-form-urlencoded")],
        form(&[("token", token.as_str()), ("client_id", client_id.as_str())]).as_bytes(),
    );
    assert_eq!(
        revoked.status,
        200,
        "the client revokes its token: {}",
        revoked.text()
    );
    assert_refused(&node.chat(&token), "a revoked token on resource A");
}

#[test]
fn without_public_url_every_issuer_path_answers_as_no_route_and_boot_succeeds() {
    let node = boot(
        "dormant",
        Shape {
            public_url: false,
            block: None,
        },
    );
    let data = [
        ("GET", METADATA),
        ("GET", "/jwks"),
        ("GET", "/authorize"),
        ("POST", "/token"),
        ("POST", "/register"),
        ("POST", "/revoke"),
        ("POST", "/par"),
        ("POST", "/device_authorization"),
    ];
    // A caller with a valid key is told the truth about an unknown path (404); anyone else gets
    // the one 401. A dormant issuer path is an unknown path to both.
    let (status, minted) =
        node.gateway
            .admin("POST", "/api/v1/admin/keys", Some(r#"{"name":"dormant"}"#));
    assert!(status < 300, "mint a key: {status} {minted}");
    let key = minted
        .split("\"token\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("the admin API mints a key: {minted}"))
        .to_owned();
    let verified = bearer(&key);
    for (method, path) in data {
        for (caller, headers) in [
            (
                "a caller that has not authenticated",
                vec![("Content-Type", "application/x-www-form-urlencoded")],
            ),
            (
                "a verified caller",
                vec![
                    ("Content-Type", "application/x-www-form-urlencoded"),
                    ("Authorization", verified.as_str()),
                ],
            ),
        ] {
            let reply = send(node.data(), method, path, &headers, b"");
            let unrouted = send(node.data(), method, "/no-such-issuer-path", &headers, b"");
            assert_eq!(
                (reply.status, reply.text()),
                (unrouted.status, unrouted.text()),
                "{method} {path} with no public_url answers {caller} exactly as no route"
            );
            assert_eq!(
                (
                    reply.status,
                    reply
                        .header("www-authenticate")
                        .map(|value| value.to_owned())
                ),
                (
                    unrouted.status,
                    unrouted
                        .header("www-authenticate")
                        .map(|value| value.to_owned())
                ),
                "{method} {path} challenges {caller} as no route does"
            );
        }
        let reply = send(
            node.data(),
            method,
            path,
            &[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Authorization", verified.as_str()),
            ],
            b"",
        );
        assert_eq!(
            reply.status,
            404,
            "{method} {path} with no public_url, to a verified caller: {}",
            reply.text()
        );
    }
    for (method, path) in [
        ("GET", "/oauth/consent"),
        ("POST", "/oauth/consent"),
        ("GET", "/oauth/device"),
        ("POST", "/oauth/device"),
    ] {
        let reply = node.operator(method, path);
        assert_eq!(
            reply.status,
            404,
            "{method} {path} on the admin listener with no public_url: {}",
            reply.text()
        );
    }
}

#[test]
fn with_no_block_a_scopeless_token_authenticates_and_is_refused_at_approve() {
    let node = boot(
        "no-block",
        Shape {
            public_url: true,
            block: None,
        },
    );
    let document = metadata(&node);
    // With no block the ceiling is empty: the client asks no scope, and is granted none.
    let client_id = register(&node, &document, None);
    let token = authorize(&node, &document, &client_id, None);

    let reply = node.chat(&token);
    assert_eq!(
        reply.status,
        403,
        "a token holding no bound scope authenticates and is refused at Approve: {} {}",
        reply.status,
        reply.text()
    );
}
