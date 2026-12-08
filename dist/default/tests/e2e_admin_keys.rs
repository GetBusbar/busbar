// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin listener and the credentials the Console's connector presents to it, through the real
//! binary: an admin key the operator minted (`POST /api/v1/admin/keys` with `admin.scope`) is served
//! on an `admin_auth: [admin-tokens, keys]` chain and refused once revoked; every refused admin
//! credential is answered with the 401 refusal, never a closed connection; and the operator may
//! add `keys` to its own chain, while a chain that drops the caller's own method is still refused.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::e2e_support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use busbar_contract::json::{json, JsonValueTrait as _};
use e2e_support::{bearer, Deployment, Key, Node, Reply, ADMIN_TOKEN};

/// One admin request with this bearer on its own connection. `None`: the node closed the
/// connection without writing an answer.
fn ask(
    node: &Node,
    method: &str,
    path: &str,
    token: &str,
    extra: &[(&str, &str)],
    body: &[u8],
) -> Option<Reply> {
    let port = node.admin;
    let mut stream =
        TcpStream::connect(("127.0.0.1", port)).expect("connect to the admin listener");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nAuthorization: {}\r\n",
        bearer(token)
    );
    for (name, value) in extra {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if method != "GET" || !body.is_empty() {
        head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).expect("send the head");
    let _ = stream.write_all(body);
    let _ = stream.flush();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    (!raw.is_empty()).then(|| Reply::parse(&raw))
}

/// [`ask`], which must be answered.
fn answered(
    node: &Node,
    method: &str,
    path: &str,
    token: &str,
    extra: &[(&str, &str)],
    body: &[u8],
    what: &str,
) -> Reply {
    ask(node, method, path, token, extra, body).unwrap_or_else(|| {
        panic!("{what}: the admin listener closed the connection with no answer (curl 52)")
    })
}

/// The admin listener's credential refusal: 401, the `Bearer` challenge and the admin envelope's
/// `unauthorized` code.
fn assert_refused(reply: &Reply, what: &str) {
    assert_eq!(reply.status, 401, "{what} is refused 401: {}", reply.text());
    assert_eq!(
        reply.header("www-authenticate"),
        Some("Bearer"),
        "{what}: the refusal carries the Bearer challenge"
    );
    assert_eq!(
        reply.json()["error"]["code"].as_str(),
        Some("unauthorized"),
        "{what}: the refusal body is the admin envelope: {}",
        reply.text()
    );
}

fn keys_node(tag: &str) -> Node {
    Deployment::new(tag)
        .admin_auth("[admin-tokens, keys]")
        .boot()
}

/// ADMIN-KEY-AUTH (P0, Console "Add an Engine"): a full-scope admin key the operator minted is
/// served on the admin listener; once revoked it is refused 401.
#[test]
fn a_minted_full_admin_key_is_served_on_the_admin_listener_until_revoked() {
    let node = keys_node("admin-key");
    let key = node.mint(&json!({ "name": "console-connector", "admin": { "scope": "full" } }));
    let listed = node.operator("GET", &format!("/api/v1/admin/keys/{}", key.id), None);
    assert_eq!(
        listed.status,
        200,
        "the operator reads the key: {}",
        listed.text()
    );
    assert!(
        !listed.json()["admin"].is_null(),
        "the minted key holds an admin grant: {}",
        listed.text()
    );

    let whoami = answered(
        &node,
        "GET",
        "/api/v1/admin/whoami",
        &key.token,
        &[],
        b"",
        "whoami with the admin key",
    );
    assert_eq!(
        whoami.status,
        200,
        "the admin key is served: {}",
        whoami.text()
    );
    let who = whoami.json();
    assert_eq!(
        who["principal"].as_str(),
        Some(format!("key:{}", key.id).as_str()),
        "the admin key is identified as its key: {}",
        whoami.text()
    );
    assert_eq!(
        who["scope"].as_str(),
        Some("full"),
        "the admin key holds its full scope: {}",
        whoami.text()
    );
    let keys = answered(
        &node,
        "GET",
        "/api/v1/admin/keys",
        &key.token,
        &[],
        b"",
        "GET /keys with the admin key",
    );
    assert_eq!(
        keys.status,
        200,
        "a read with the admin key is served: {}",
        keys.text()
    );
    let minted = json!({ "name": "connector-made" }).to_string();
    let made = answered(
        &node,
        "POST",
        "/api/v1/admin/keys",
        &key.token,
        &[],
        minted.as_bytes(),
        "a write with the admin key",
    );
    assert!(
        made.status < 300,
        "a write with the full admin key is served: {} {}",
        made.status,
        made.text()
    );
    // GROUP-CREATE-PANIC: a config-plane write with the admin key, a group create, is served 201
    // (published as a fresh generation, never a panic), and the key is still served after it.
    let group = json!({ "name": "connector-group", "config": {} }).to_string();
    let created = answered(
        &node,
        "POST",
        "/api/v1/admin/groups",
        &key.token,
        &[],
        group.as_bytes(),
        "a group create with the admin key",
    );
    assert_eq!(
        created.status,
        201,
        "a group create with the full admin key is served: {}",
        created.text()
    );
    let after = answered(
        &node,
        "GET",
        "/api/v1/admin/groups/connector-group",
        &key.token,
        &[],
        b"",
        "a group read with the admin key after the create",
    );
    assert_eq!(
        after.status,
        200,
        "the admin key reads the created group: {}",
        after.text()
    );

    let revoked = node.operator(
        "POST",
        &format!("/api/v1/admin/keys/{}/revoke", key.id),
        None,
    );
    assert_eq!(
        revoked.status,
        200,
        "the operator revokes the key: {}",
        revoked.text()
    );
    let refused = answered(
        &node,
        "GET",
        "/api/v1/admin/keys",
        &key.token,
        &[],
        b"",
        "the revoked admin key",
    );
    assert_refused(&refused, "the revoked admin key");
}

/// ADMIN-401-DROPPED: every refused admin credential is answered with the 401 refusal and its
/// body, never a closed connection.
#[test]
fn refused_admin_credentials_are_answered_401_with_the_refusal() {
    let node = keys_node("admin-refusals");
    let data_key = node.mint(&json!({ "name": "data-only" }));
    for (token, what) in [
        ("not-the-operator-token", "a wrong operator token"),
        ("bbk_not.a.signed.key", "a forged busbar key"),
        (data_key.token.as_str(), "a data key with no admin grant"),
    ] {
        let reply = answered(&node, "GET", "/api/v1/admin/keys", token, &[], b"", what);
        assert_refused(&reply, what);
    }
}

/// ADMIN-AUTH-GUARD: an operator authenticated by `admin-tokens` at full scope adds `keys` to its
/// own chain (the new chain still holds `admin-tokens`): accepted. A chain that drops the
/// caller's own method is still refused BUSBAR-8107.
#[test]
fn the_operator_adds_keys_to_its_admin_chain_but_cannot_drop_its_own_method() {
    let node = Deployment::new("admin-auth-guard").boot();
    let etag = |node: &Node| {
        let read = node.operator("GET", "/api/v1/admin/admin-auth", None);
        assert_eq!(
            read.status,
            200,
            "the operator reads admin-auth: {}",
            read.text()
        );
        read.header("etag")
            .unwrap_or_else(|| panic!("GET /admin-auth states an ETag: {:?}", read.headers))
            .to_owned()
    };

    let dropped = json!({ "admin_auth": ["keys"] }).to_string();
    let tag = etag(&node);
    let refused = answered(
        &node,
        "PUT",
        "/api/v1/admin/admin-auth",
        ADMIN_TOKEN,
        &[("If-Match", tag.as_str())],
        dropped.as_bytes(),
        "PUT dropping admin-tokens",
    );
    assert_eq!(
        refused.status,
        409,
        "a chain dropping the caller's method is refused: {}",
        refused.text()
    );
    assert!(
        refused.text().contains("BUSBAR-8107"),
        "the refusal is BUSBAR-8107: {}",
        refused.text()
    );

    let kept = json!({ "admin_auth": ["admin-tokens", "keys"] }).to_string();
    let tag = etag(&node);
    let accepted = answered(
        &node,
        "PUT",
        "/api/v1/admin/admin-auth",
        ADMIN_TOKEN,
        &[("If-Match", tag.as_str())],
        kept.as_bytes(),
        "PUT keeping admin-tokens",
    );
    assert_eq!(
        accepted.status,
        200,
        "a chain keeping the caller's method is accepted: {}",
        accepted.text()
    );
    let read = node.operator("GET", "/api/v1/admin/admin-auth", None);
    assert_eq!(
        read.status,
        200,
        "the operator still reads admin-auth: {}",
        read.text()
    );
    assert_eq!(
        read.json()["modules"],
        json!(["admin-tokens", "keys"]),
        "the new chain is in force: {}",
        read.text()
    );
}

/// The door's 401 naming `reason` (ADMIN-API 1.6 reason table): the refusal [`assert_refused`]
/// checks, the frozen message, and `error.reason`.
fn assert_reason(reply: &Reply, reason: &str, what: &str) {
    assert_refused(reply, what);
    let body = reply.json();
    let error = &body["error"];
    assert_eq!(
        error["message"].as_str(),
        Some("missing or invalid admin credential (Bearer)"),
        "{what}: {}",
        reply.text()
    );
    assert_eq!(
        error["reason"].as_str(),
        Some(reason),
        "{what}: {}",
        reply.text()
    );
}

/// `GET /info` with `token` on the admin listener.
fn info(node: &Node, token: &str, what: &str) -> Reply {
    answered(node, "GET", "/api/v1/admin/info", token, &[], b"", what)
}

/// Mint as the operator; the key and its expiry (Unix seconds).
fn mint_expiring(node: &Node, spec: &busbar_contract::json::Value) -> (Key, u64) {
    let reply = node.operator("POST", "/api/v1/admin/keys", Some(spec));
    assert_eq!(reply.status, 201, "the operator mints: {}", reply.text());
    let minted = reply.json();
    let text = |name: &str| {
        minted[name]
            .as_str()
            .expect("a minted key field")
            .to_owned()
    };
    let expires_at = minted["expires_at"]
        .as_u64()
        .or_else(|| minted["expires_at"].as_str()?.parse().ok())
        .expect("the mint states the key's expiry");
    let key = Key {
        id: text("id"),
        token: text("token"),
    };
    (key, expires_at)
}

/// `token` with ONE character of its signature changed: the same claims, a signature this node
/// did not make.
fn tampered(token: &str) -> String {
    let (head, signature) = token.rsplit_once('.').expect("a signed key token");
    let mut signature: Vec<char> = signature.chars().collect();
    let at = signature.len() / 2;
    signature[at] = if signature[at] == 'A' { 'B' } else { 'A' };
    format!("{head}.{}", signature.into_iter().collect::<String>())
}

/// ERR-ADMIN-credential_revoked: a read-only admin key the operator minted, served on `GET /info`,
/// is answered `credential_revoked` once revoked. A data-only key (live or revoked), a credential
/// no key holds and the revoked token with its signature altered stay `credential_invalid`, so the
/// door says nothing about keys the caller does not hold.
#[test]
fn a_revoked_admin_key_is_refused_credential_revoked() {
    let node = keys_node("admin-reason-revoked");
    let reader = node.mint(&json!({ "name": "reader", "admin": { "scope": "read-only" } }));
    let data = node.mint(&json!({ "name": "data-only" }));
    let served = info(&node, &reader.token, "the live admin key");
    assert_eq!(
        served.status,
        200,
        "the admin key is served: {}",
        served.text()
    );
    assert_reason(
        &info(&node, &data.token, "a live data key"),
        "credential_invalid",
        "a live data key",
    );
    for key in [&reader, &data] {
        let revoked = node.operator(
            "POST",
            &format!("/api/v1/admin/keys/{}/revoke", key.id),
            None,
        );
        assert_eq!(revoked.status, 200, "revoke: {}", revoked.text());
    }
    let refused = info(&node, &reader.token, "the revoked admin key");
    assert_reason(&refused, "credential_revoked", "the revoked admin key");
    let generic = info(&node, "bbk_not.a.signed.key", "a forged busbar key");
    assert_reason(&generic, "credential_invalid", "a forged busbar key");
    assert_eq!(
        refused.header_names(),
        generic.header_names(),
        "the named refusal carries the generic refusal's headers"
    );
    for (token, what) in [
        (data.token.clone(), "a revoked data key"),
        (
            tampered(&reader.token),
            "the revoked admin key with its signature altered",
        ),
    ] {
        assert_reason(&info(&node, &token, what), "credential_invalid", what);
    }
}

/// ERR-ADMIN-credential_expired: a read-only admin key minted with a 5s lifetime, served on
/// `GET /info`, is answered `credential_expired` once its expiry passes. A data-only key past the
/// same expiry and the expired token with its signature altered stay `credential_invalid`.
#[test]
fn an_expired_admin_key_is_refused_credential_expired() {
    let node = keys_node("admin-reason-expired");
    let (reader, expires_at) = mint_expiring(
        &node,
        &json!({ "name": "reader", "admin": { "scope": "read-only" }, "expires_in": "5s" }),
    );
    let (data, data_expires_at) =
        mint_expiring(&node, &json!({ "name": "data-only", "expires_in": "5s" }));
    let served = info(&node, &reader.token, "the live admin key");
    assert_eq!(
        served.status,
        200,
        "the admin key is served: {}",
        served.text()
    );
    let past = expires_at.max(data_expires_at);
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("a clock after the epoch")
            .as_secs()
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while now() <= past {
        assert!(
            std::time::Instant::now() < deadline,
            "the expiry is within the lifetime"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_reason(
        &info(&node, &reader.token, "the expired admin key"),
        "credential_expired",
        "the expired admin key",
    );
    for (token, what) in [
        (data.token.clone(), "an expired data key"),
        (
            tampered(&reader.token),
            "the expired admin key with its signature altered",
        ),
    ] {
        assert_reason(&info(&node, &token, what), "credential_invalid", what);
    }
}
