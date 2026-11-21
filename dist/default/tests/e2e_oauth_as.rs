// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Busbar as an OAuth 2.1 authorization server, end to end on the real binary and its native
//! listeners: a client registers itself (RFC 7591 dynamic client registration) or names itself by
//! the URL of its client ID metadata document (CIMD), runs the authorization code flow with PKCE
//! S256 (the browser goes to the operator's consent screen on the admin listener, the operator
//! approves, the browser comes back with a code), exchanges the code at the token endpoint,
//! refreshes, and revokes (RFC 7009). The refusals OAuth 2.1 owes stay refusals here: a code is
//! never exchanged without its verifier or twice, a registration may not ask past the operator's
//! `default_grant` ceiling, a rotated refresh token is a new one, and a revoked refresh token
//! mints nothing.
//!
//! The metadata document is fetched by the node itself, over TLS, on its open-web egress class:
//! the document host is a public IP literal ([`DOCUMENT_IP`]), so the destination guard (private
//! reach refused) lets the dial through, and the node reaches it through an HTTP CONNECT proxy
//! named by `HTTPS_PROXY` that tunnels to a loopback TLS host presenting a leaf for that IP,
//! issued by a test CA the node trusts for exactly that destination (`outbound.tls.destinations`),
//! as `e2e_push_delivery.rs` reaches its webhook.
//!
//! Every fact here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(linked_section_tools)]

mod common;
mod e2e_support;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{bearer, send, Deployment, Node, Reply, ADMIN_TOKEN};

const METADATA: &str = "/.well-known/oauth-authorization-server";
/// The one scope the operator lets a self-registered client ask for (`oauth_as.default_grant`).
const SCOPE: &str = "read";
/// The client's loopback redirect URI (RFC 8252 s7.3). The node only names it in a `Location`;
/// nothing dials it.
const REDIRECT_URI: &str = "http://127.0.0.1:9999/cb";
/// RFC 7636 appendix B: the verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// The client's `state` (RFC 6749 s4.1.2: returned verbatim).
const STATE: &str = "s1";
/// The one resource owner of the issuer's grants: the operator who approves them.
const OPERATOR: &str = "busbar-operator";
/// The metadata document's host: a public IP literal, so the destination guard lets it through;
/// the egress proxy carries the dial to the loopback document host.
const DOCUMENT_IP: &str = "1.2.3.4";
/// The metadata-document client's identity: the URL its document is served at.
const CIMD_CLIENT_ID: &str = "https://1.2.3.4/oauth-client";
/// The path of [`CIMD_CLIENT_ID`] on its host.
const CIMD_PATH: &str = "/oauth-client";

/// A node whose issuer serves: the MCP plane's `/mcp` route (route 2) bound to its audience on the
/// data listener (a protected resource the issuer grants for; core reads an audience only from
/// `routes.<id>.audience`, CC-53) and the issuer's block letting a self-registered client ask for
/// [`SCOPE`].
fn issuing(tag: &str) -> Deployment {
    Deployment::new(tag).section(&format!(
        "tools:\n  canonical_uri: \"http://127.0.0.1:{{data_port}}/mcp\"\n  \
         routes:\n    \"2\": {{ audience: \"http://127.0.0.1:{{data_port}}/mcp\" }}\n\
         oauth_as: {{ default_grant: [{SCOPE}] }}\n"
    ))
}

/// RFC 3986 s2.3: every byte but the unreserved ones, percent-encoded.
fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

/// A percent-encoded component, decoded (`+` is a space in a form value).
fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 3 <= bytes.len() => match u8::from_str_radix(&value[i + 1..i + 3], 16) {
                Ok(byte) => {
                    out.push(byte);
                    i += 3;
                }
                Err(_) => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out).expect("the node writes UTF-8")
}

/// `application/x-www-form-urlencoded` of `pairs`.
fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
    pairs
        .iter()
        .map(|(name, value)| format!("{}={}", encode(name), encode(value)))
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes()
}

/// The raw value of query parameter `name` in `url`.
fn query_param(url: &str, name: &str) -> Option<String> {
    url.split_once('?')?
        .1
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
}

/// The loopback port and the path (with its query) of an absolute `http://127.0.0.1:<port>` URL.
fn on_loopback(url: &str) -> (u16, String) {
    let rest = url
        .strip_prefix("http://127.0.0.1:")
        .unwrap_or_else(|| panic!("`{url}` is on a loopback listener of the node"));
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let port = rest[..split]
        .parse()
        .unwrap_or_else(|_| panic!("`{url}` names a port"));
    let path = match &rest[split..] {
        "" => "/".to_owned(),
        path if path.starts_with('?') => format!("/{path}"),
        path => path.to_owned(),
    };
    (port, path)
}

/// The path of `url`, without its query.
fn path_of(url: &str) -> String {
    let (_, path) = on_loopback(url);
    path.split('?').next().unwrap_or_default().to_owned()
}

/// The `Location` an answer redirects to.
fn location(reply: &Reply) -> String {
    reply
        .header("location")
        .unwrap_or_else(|| panic!("a redirect names its Location: {}", reply.text()))
        .to_owned()
}

/// The claims of a JWS compact access token, and its protected header.
fn jws_parts(token: &str) -> (Value, Value) {
    let mut parts = token.split('.');
    let mut part = |what: &str| {
        let encoded = parts
            .next()
            .unwrap_or_else(|| panic!("the access token is a JWS with a {what}: {token}"));
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .unwrap_or_else(|_| panic!("the access token's {what} is base64url: {token}"));
        busbar_contract::json::parse_value(&bytes)
            .unwrap_or_else(|_| panic!("the access token's {what} is JSON: {token}"))
    };
    let header = part("header");
    let claims = part("payload");
    (header, claims)
}

/// The operator's browser: one cookie store across the node's two loopback listeners (cookies
/// do not isolate by port, RFC 6265 s8.5), with the operator's admin credential on every request
/// it makes to the admin listener, where the consent screen lives.
struct Browser {
    admin: u16,
    /// `(name, value, path)`.
    cookies: Vec<(String, String, String)>,
}

impl Browser {
    fn of(node: &Node) -> Browser {
        Browser {
            admin: node.admin,
            cookies: Vec::new(),
        }
    }

    /// RFC 6265 s5.1.4.
    fn cookie_header(&self, path: &str) -> Option<String> {
        let sent: Vec<String> = self
            .cookies
            .iter()
            .filter(|(_, _, scope)| {
                path == scope
                    || (path.starts_with(scope.as_str())
                        && (scope.ends_with('/') || path[scope.len()..].starts_with('/')))
            })
            .map(|(name, value, _)| format!("{name}={value}"))
            .collect();
        (!sent.is_empty()).then(|| sent.join("; "))
    }

    fn keep(&mut self, reply: &Reply, request_path: &str) {
        for (name, value) in &reply.headers {
            if name != "set-cookie" {
                continue;
            }
            let mut attributes = value.split(';');
            let Some((cookie, content)) = attributes.next().and_then(|nv| nv.split_once('='))
            else {
                panic!("a Set-Cookie names a cookie: {value}");
            };
            let (cookie, content) = (cookie.trim().to_owned(), content.trim().to_owned());
            let mut scope = None;
            let mut expired = false;
            for attribute in attributes {
                let (key, val) = attribute.split_once('=').unwrap_or((attribute, ""));
                match key.trim().to_ascii_lowercase().as_str() {
                    "path" => scope = Some(val.trim().to_owned()),
                    "max-age" => expired = val.trim() == "0",
                    _ => {}
                }
            }
            let scope = scope
                .filter(|p| p.starts_with('/'))
                .unwrap_or_else(|| match request_path.rfind('/') {
                    Some(0) | None => "/".to_owned(),
                    Some(at) => request_path[..at].to_owned(),
                });
            self.cookies
                .retain(|(name, _, path)| !(name == &cookie && path == &scope));
            if !expired {
                self.cookies.push((cookie, content, scope));
            }
        }
    }

    fn request(&mut self, method: &str, url: &str, body: Option<&[(&str, &str)]>) -> Reply {
        let (port, target) = on_loopback(url);
        let path = target.split('?').next().unwrap_or_default().to_owned();
        let cookie = self.cookie_header(&path);
        let authorization = bearer(ADMIN_TOKEN);
        let origin = format!("http://127.0.0.1:{port}");
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(cookie) = cookie.as_deref() {
            headers.push(("Cookie", cookie));
        }
        if port == self.admin {
            headers.push(("Authorization", authorization.as_str()));
        }
        let encoded = body.map(form).unwrap_or_default();
        if body.is_some() {
            // A browser names the document's origin on every form POST.
            headers.push(("Origin", origin.as_str()));
            headers.push(("Content-Type", "application/x-www-form-urlencoded"));
        }
        let reply = send(port, method, &target, &headers, &encoded);
        self.keep(&reply, &path);
        reply
    }
}

/// The CSRF token the consent form carries.
fn csrf_of(page: &str) -> String {
    page.split("name=\"csrf_token\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("the consent form carries a CSRF token: {page}"))
        .to_owned()
}

/// The authorization code flow for `client_id`, as the client starts it and the operator's
/// browser completes it: `/authorize` on the data listener, the consent screen on the admin
/// listener, the operator's approval, and back. Answers the code the client's redirect URI is
/// handed, after checking the redirect is the client's, with its `state` and the issuer
/// (RFC 9207).
fn approved_code(node: &Node, public_url: &str, client_id: &str) -> String {
    let mut browser = Browser::of(node);
    let authorize = format!(
        "{public_url}/authorize?response_type=code&client_id={}&redirect_uri={}&state={STATE}\
         &scope={SCOPE}&code_challenge={CHALLENGE}&code_challenge_method=S256",
        encode(client_id),
        encode(REDIRECT_URI),
    );
    let started = browser.request("GET", &authorize, None);
    assert_eq!(
        started.status,
        302,
        "/authorize sends the browser to the consent screen: {}",
        started.text()
    );
    let consent = location(&started);
    assert_eq!(
        on_loopback(&consent).0,
        node.admin,
        "the consent screen is on the admin listener, never on the data listener: {consent}"
    );
    assert_eq!(path_of(&consent), "/oauth/consent", "{consent}");

    let screen = browser.request("GET", &consent, None);
    assert_eq!(
        screen.status,
        200,
        "the consent screen renders: {}",
        screen.text()
    );
    let page = screen.text();
    let return_to = decode(&query_param(&consent, "return").expect("the pending request"));
    let reference = query_param(&consent, "ref").expect("the starting browser");
    let csrf = csrf_of(&page);
    let answered = browser.request(
        "POST",
        &format!("http://127.0.0.1:{}/oauth/consent", node.admin),
        Some(&[
            ("return", return_to.as_str()),
            ("ref", reference.as_str()),
            ("csrf_token", csrf.as_str()),
            ("answer", "approve"),
        ]),
    );
    assert_eq!(
        answered.status,
        302,
        "the approval hands the browser back: {}",
        answered.text()
    );
    let back = location(&answered);
    assert_eq!(on_loopback(&back).0, node.data, "{back}");
    assert_eq!(path_of(&back), "/authorize", "{back}");

    let approved = browser.request("GET", &back, None);
    assert_eq!(
        approved.status,
        302,
        "the approved request redirects: {}",
        approved.text()
    );
    let redirect = location(&approved);
    assert!(
        redirect.starts_with(&format!("{REDIRECT_URI}?")),
        "an approved request goes to the client's own redirect URI: {redirect}"
    );
    assert_eq!(
        query_param(&redirect, "state").as_deref(),
        Some(STATE),
        "{redirect}"
    );
    assert_eq!(
        query_param(&redirect, "iss")
            .map(|iss| decode(&iss))
            .as_deref(),
        Some(public_url),
        "RFC 9207 s2: the authorization response names its issuer: {redirect}"
    );
    let code = decode(
        &query_param(&redirect, "code")
            .unwrap_or_else(|| panic!("the approved request carries a code: {redirect}")),
    );
    assert!(!code.is_empty(), "{redirect}");
    code
}

/// A form POST at the token endpoint (or any of the issuer's form endpoints).
fn post_form(node: &Node, path: &str, pairs: &[(&str, &str)]) -> Reply {
    send(
        node.data,
        "POST",
        path,
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &form(pairs),
    )
}

/// The code exchanged at `/token`, with the verifier when one is given.
fn exchange(node: &Node, client_id: &str, code: &str, verifier: Option<&str>) -> Reply {
    let mut pairs = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("client_id", client_id),
        ("redirect_uri", REDIRECT_URI),
    ];
    if let Some(verifier) = verifier {
        pairs.push(("code_verifier", verifier));
    }
    post_form(node, "/token", &pairs)
}

/// A refresh at `/token`.
fn refresh(node: &Node, client_id: &str, refresh_token: &str) -> Reply {
    post_form(
        node,
        "/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client_id),
        ],
    )
}

/// The OAuth error code of a refusal.
fn error_of(reply: &Reply) -> String {
    reply.json()["error"]
        .as_str()
        .unwrap_or_else(|| panic!("a refusal names its OAuth error: {}", reply.text()))
        .to_owned()
}

/// A token response's access and refresh tokens, after checking it is a Bearer response the
/// client may not cache, and that the access token is the issuer's: signed under a key it
/// publishes, naming it as issuer, the client, the operator and the granted scope.
fn tokens(node: &Node, public_url: &str, client_id: &str, reply: &Reply) -> (String, String) {
    assert_eq!(
        reply.status,
        200,
        "the token endpoint mints: {}",
        reply.text()
    );
    let cache = reply.header("cache-control").unwrap_or_default();
    assert!(
        cache
            .split(',')
            .any(|directive| directive.trim() == "no-store"),
        "RFC 6749 s5.1: a token response is never cached: Cache-Control `{cache}`"
    );
    let body = reply.json();
    assert_eq!(body["token_type"].as_str(), Some("Bearer"), "{body}");
    let access = body["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("the response carries an access token: {body}"))
        .to_owned();
    let refresh_token = body["refresh_token"]
        .as_str()
        .unwrap_or_else(|| panic!("a client registered for refresh_token gets one: {body}"))
        .to_owned();

    let (header, claims) = jws_parts(&access);
    assert_eq!(claims["iss"].as_str(), Some(public_url), "{claims}");
    assert_eq!(claims["client_id"].as_str(), Some(client_id), "{claims}");
    assert_eq!(claims["sub"].as_str(), Some(OPERATOR), "{claims}");
    assert_eq!(claims["scope"].as_str(), Some(SCOPE), "{claims}");
    let kid = header["kid"]
        .as_str()
        .unwrap_or_else(|| panic!("the token names the key it is signed with: {header}"));
    let jwks = send(node.data, "GET", "/jwks", &[], b"");
    assert_eq!(jwks.status, 200, "{}", jwks.text());
    let published = jwks.json();
    assert!(
        published["keys"].as_array().is_some_and(|keys| keys
            .iter()
            .any(|key| key["kid"].as_str() == Some(kid))),
        "the key the token is signed with is the one the issuer publishes: {kid} not in {published}"
    );
    (access, refresh_token)
}

/// A refresh rotates (OAuth 2.1 s4.3.1: a public client's refresh token is single use), then
/// revocation (RFC 7009) ends the chain: the revoked refresh token mints nothing.
fn refresh_then_revoke(node: &Node, public_url: &str, client_id: &str, first: &str) {
    let refreshed = refresh(node, client_id, first);
    let (_, second) = tokens(node, public_url, client_id, &refreshed);
    assert_ne!(
        second, first,
        "a public client's refresh token rotates on use"
    );

    let revoked = post_form(
        node,
        "/revoke",
        &[
            ("token", second.as_str()),
            ("token_type_hint", "refresh_token"),
            ("client_id", client_id),
        ],
    );
    assert_eq!(
        revoked.status,
        200,
        "RFC 7009 s2.2: a revocation is answered 200: {}",
        revoked.text()
    );
    assert!(revoked.body.is_empty(), "{}", revoked.text());
    let after = refresh(node, client_id, &second);
    assert_eq!(
        after.status,
        400,
        "a revoked refresh token mints nothing: {}",
        after.text()
    );
    assert_eq!(error_of(&after), "invalid_grant");

    let unknown = post_form(
        node,
        "/revoke",
        &[
            ("token", "not-a-token-this-issuer-minted"),
            ("client_id", client_id),
        ],
    );
    assert_eq!(
        unknown.status,
        200,
        "RFC 7009 s2.2: revocation does not disclose whether a token exists: {}",
        unknown.text()
    );
}

#[test]
fn a_dynamically_registered_client_runs_the_pkce_code_flow_refreshes_and_revokes() {
    let deployment = issuing("oauth-as-dcr");
    let public_url = deployment.public_url();
    let node = deployment.boot();

    let metadata = send(node.data, "GET", METADATA, &[], b"");
    assert_eq!(metadata.status, 200, "{}", metadata.text());
    let metadata = metadata.json();
    for (member, path) in [
        ("authorization_endpoint", "/authorize"),
        ("token_endpoint", "/token"),
        ("revocation_endpoint", "/revoke"),
        ("registration_endpoint", "/register"),
        ("jwks_uri", "/jwks"),
    ] {
        assert_eq!(
            metadata[member].as_str(),
            Some(format!("{public_url}{path}").as_str()),
            "RFC 8414: the metadata names its {member} on public_url: {metadata}"
        );
    }
    assert_eq!(
        metadata["code_challenge_methods_supported"]
            .as_array()
            .map(|methods| methods
                .iter()
                .filter_map(|m| m.as_str())
                .collect::<Vec<_>>()),
        Some(vec!["S256"]),
        "OAuth 2.1 s4.1.1: S256 is the one PKCE method: {metadata}"
    );

    // RFC 7591: a public client registers itself.
    let registration = |scope: &str| {
        let document = busbar_contract::json::json!({
            "redirect_uris": [REDIRECT_URI],
            "token_endpoint_auth_method": "none",
            "response_types": ["code"],
            "grant_types": ["authorization_code", "refresh_token"],
            "client_name": "an e2e client",
            "scope": scope,
        })
        .to_string();
        send(
            node.data,
            "POST",
            "/register",
            &[("Content-Type", "application/json")],
            document.as_bytes(),
        )
    };
    let registered = registration(SCOPE);
    assert_eq!(
        registered.status,
        201,
        "RFC 7591 s3.2.1: a registration is created: {}",
        registered.text()
    );
    let client_id = registered.json()["client_id"]
        .as_str()
        .unwrap_or_else(|| {
            panic!(
                "the registration names its client_id: {}",
                registered.text()
            )
        })
        .to_owned();

    // The ceiling: no self-registered client asks past `default_grant`.
    let over = registration("read admin");
    assert_eq!(
        over.status,
        400,
        "a scope past the operator's ceiling is refused: {}",
        over.text()
    );
    assert_eq!(error_of(&over), "invalid_client_metadata");

    // OAuth 2.1 s4.1.3: a code issued under a challenge is never exchanged without its verifier.
    let code = approved_code(&node, &public_url, &client_id);
    let refused = exchange(&node, &client_id, &code, None);
    assert_eq!(refused.status, 400, "no code_verifier: {}", refused.text());
    assert_eq!(error_of(&refused), "invalid_grant");

    let code = approved_code(&node, &public_url, &client_id);
    let minted = exchange(&node, &client_id, &code, Some(VERIFIER));
    let (_, first) = tokens(&node, &public_url, &client_id, &minted);

    // A code is single use.
    let replayed = exchange(&node, &client_id, &code, Some(VERIFIER));
    assert_eq!(replayed.status, 400, "a spent code: {}", replayed.text());
    assert_eq!(error_of(&replayed), "invalid_grant");

    // RFC 6749 s4.1.2 and RFC 9700 s4.14.2: a code presented twice revokes what it was exchanged
    // for, so the refresh token the first exchange minted is dead.
    let after_replay = refresh(&node, &client_id, &first);
    assert_eq!(
        after_replay.status,
        400,
        "a replayed code revokes the grant it minted: {}",
        after_replay.text()
    );
    assert_eq!(error_of(&after_replay), "invalid_grant");

    let code = approved_code(&node, &public_url, &client_id);
    let minted = exchange(&node, &client_id, &code, Some(VERIFIER));
    let (_, first) = tokens(&node, &public_url, &client_id, &minted);
    refresh_then_revoke(&node, &public_url, &client_id, &first);
}

#[test]
fn a_client_id_metadata_document_client_runs_the_pkce_code_flow_refreshes_and_revokes() {
    let document = busbar_contract::json::json!({
        "client_id": CIMD_CLIENT_ID,
        "client_name": "an e2e metadata-document client",
        "redirect_uris": [REDIRECT_URI],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "scope": SCOPE,
    });
    let host = DocumentHost::start(document.to_string());
    let proxy = Proxy::start(host.port);
    let ca = serde_json::to_string(&host.ca_pem).expect("a YAML-compatible PEM string");
    let deployment = issuing("oauth-as-cimd")
        .section(&format!(
            "outbound:\n  tls:\n    destinations:\n      - match: \"{DOCUMENT_IP}\"\n        \
             trust_anchors: [{ca}]\n"
        ))
        // The issuer says why a document fetch failed only at debug.
        .section("log: \"debug\"\n")
        .env("HTTPS_PROXY", &format!("http://127.0.0.1:{}", proxy.port))
        .env("NO_PROXY", "localhost,127.0.0.1");
    let public_url = deployment.public_url();
    let node = deployment.boot();

    // The node fetches the document when /authorize first names the client: before the consent
    // flow runs, the fetch is seen to have crossed the proxy and reached the document host.
    let probe = send(
        node.data,
        "GET",
        &format!(
            "/authorize?response_type=code&client_id={}&redirect_uri={}&state={STATE}\
             &scope={SCOPE}&code_challenge={CHALLENGE}&code_challenge_method=S256",
            encode(CIMD_CLIENT_ID),
            encode(REDIRECT_URI),
        ),
        &[],
        b"",
    );
    assert_eq!(
        probe.status,
        302,
        "the metadata-document client is known once its document is fetched: {}; proxy CONNECTs \
         {:?}; document host {:?}; node log on the fetch:\n{}",
        probe.text(),
        proxy.connects(),
        host.events(),
        node.log()
            .lines()
            .filter(|line| line.contains(CIMD_CLIENT_ID) || line.contains("fetch"))
            .collect::<Vec<_>>()
            .join("\n")
    );

    let code = approved_code(&node, &public_url, CIMD_CLIENT_ID);
    assert!(
        proxy
            .connects()
            .iter()
            .any(|target| target == &format!("{DOCUMENT_IP}:443")),
        "the node fetched the document at its client_id, over the egress path: {:?}",
        proxy.connects()
    );
    assert!(
        host.served() >= 1,
        "the document host was asked for the document at {CIMD_PATH}"
    );

    let minted = exchange(&node, CIMD_CLIENT_ID, &code, Some(VERIFIER));
    // The document's URL is the client's identity, verbatim.
    let (_, first) = tokens(&node, &public_url, CIMD_CLIENT_ID, &minted);
    refresh_then_revoke(&node, &public_url, CIMD_CLIENT_ID, &first);
}

/// The client's metadata document host: a loopback TLS server presenting a leaf for
/// [`DOCUMENT_IP`] issued by a test CA, answering `GET` [`CIMD_PATH`] with the document and
/// anything else with 404, keeping what each connection did (accepted, handshake, request line).
struct DocumentHost {
    port: u16,
    ca_pem: String,
    events: Arc<Mutex<Vec<String>>>,
}

impl DocumentHost {
    fn start(document: String) -> DocumentHost {
        use busbar_contract::crypto::testing::rcgen;
        let ca_key = rcgen::KeyPair::generate().expect("the document host's CA key");
        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).expect("CA parameters");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params
            .self_signed(&ca_key)
            .expect("the document host's CA");
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = rcgen::KeyPair::generate().expect("the document host's leaf key");
        let leaf = rcgen::CertificateParams::new(vec![DOCUMENT_IP.to_owned()])
            .expect("the document host's IP SAN")
            .signed_by(&leaf_key, &issuer)
            .expect("the document host's leaf");
        let config = busbar_contract::crypto::tls::server_config(|b| {
            b.with_no_client_auth().with_single_cert(
                vec![leaf.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der())
                    .expect("the leaf key DER"),
            )
        })
        .expect("the document host's TLS configuration");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the document host");
        let port = listener.local_addr().expect("its address").port();
        let events = Arc::new(Mutex::new(Vec::new()));
        let count = Arc::clone(&events);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (config, count, document) =
                    (Arc::clone(&config), Arc::clone(&count), document.clone());
                std::thread::spawn(move || {
                    let mut conn = conn;
                    if conn
                        .set_read_timeout(Some(Duration::from_secs(20)))
                        .is_err()
                        || conn
                            .set_write_timeout(Some(Duration::from_secs(20)))
                            .is_err()
                    {
                        return;
                    }
                    let note = |event: String| count.lock().expect("the events").push(event);
                    note("accepted".to_owned());
                    let Ok(mut session) = rustls::ServerConnection::new(config) else {
                        return;
                    };
                    if let Err(error) = session.complete_io(&mut conn) {
                        note(format!("handshake failed: {error}"));
                        return;
                    }
                    note(format!(
                        "handshake done, alpn {:?}, still handshaking {}",
                        session.alpn_protocol().map(String::from_utf8_lossy),
                        session.is_handshaking()
                    ));
                    let mut tls = rustls::StreamOwned::new(session, conn);
                    let Some(head) = read_head(&mut tls) else {
                        note("no request head".to_owned());
                        return;
                    };
                    let line = head.lines().next().unwrap_or_default().to_owned();
                    note(format!("request: {line}"));
                    if line.starts_with(&format!("GET {CIMD_PATH} ")) {
                        common::upstream::respond(&mut tls, 200, &document);
                    } else {
                        common::upstream::respond(&mut tls, 404, &"{}");
                    }
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        });
        DocumentHost {
            port,
            ca_pem: ca.pem(),
            events,
        }
    }

    /// What each connection did, in order.
    fn events(&self) -> Vec<String> {
        self.events.lock().expect("the events").clone()
    }

    /// How many times the document was asked for at its path.
    fn served(&self) -> usize {
        self.events()
            .iter()
            .filter(|event| event.starts_with(&format!("request: GET {CIMD_PATH} ")))
            .count()
    }
}

/// One request head read off `conn`.
fn read_head(conn: &mut impl Read) -> Option<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Some(String::from_utf8_lossy(&buf[..at + 4]).into_owned());
        }
        let n = conn.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// The egress proxy the node is pointed at (`HTTPS_PROXY`): it keeps every CONNECT target it is
/// asked for and tunnels each to the document host's loopback port.
struct Proxy {
    port: u16,
    connects: Arc<Mutex<Vec<String>>>,
}

impl Proxy {
    fn start(to: u16) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the proxy");
        let port = listener.local_addr().expect("its address").port();
        let connects = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&connects);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let seen = Arc::clone(&seen);
                std::thread::spawn(move || tunnel(conn, to, &seen));
            }
        });
        Proxy { port, connects }
    }

    fn connects(&self) -> Vec<String> {
        self.connects.lock().expect("the connects").clone()
    }
}

/// One CONNECT: read the head byte by byte (nothing of the tunnel is read ahead), keep its target,
/// answer 200 and splice the two sockets until either side closes.
fn tunnel(mut client: TcpStream, to: u16, seen: &Mutex<Vec<String>>) {
    if client
        .set_read_timeout(Some(Duration::from_secs(20)))
        .is_err()
    {
        return;
    }
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match client.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
        if head.len() > 8192 {
            return;
        }
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let mut words = head.lines().next().unwrap_or_default().split_whitespace();
    let (Some("CONNECT"), Some(target)) = (words.next(), words.next()) else {
        let _ = client.write_all(
            b"HTTP/1.1 405 Method Not Allowed\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        );
        return;
    };
    seen.lock().expect("the connects").push(target.to_owned());
    let Ok(upstream) = TcpStream::connect(("127.0.0.1", to)) else {
        let _ = client.write_all(
            b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        );
        return;
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let _ = client.set_read_timeout(None);
    let (Ok(mut from_client), Ok(mut to_upstream)) = (client.try_clone(), upstream.try_clone())
    else {
        return;
    };
    let (mut from_upstream, mut to_client) = (upstream, client);
    let up = std::thread::spawn(move || {
        let _ = std::io::copy(&mut from_client, &mut to_upstream);
        let _ = to_upstream.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut from_upstream, &mut to_client);
    let _ = to_client.shutdown(Shutdown::Write);
    let _ = up.join();
}
