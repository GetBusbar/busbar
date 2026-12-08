// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin 401's closed reason over the actual admin listener (ADMIN-API 1.6 reason table,
//! `admin::reasons`): a key minted with an admin grant through `POST /keys`, admitted once on
//! `GET /info`, then revoked through `POST /keys/{id}/revoke` or left to pass its expiry, is answered
//! `credential_revoked` / `credential_expired`. The reason is the 1.6 addition; the status, `code`,
//! message and headers stay the 1.5.5 door's. Everything the caller does not already hold stays
//! `credential_invalid`: a credential no key holds, the same token with its signature altered, and
//! a data-plane key (no `admin` grant) whether live, revoked or expired.

use std::net::SocketAddr;

use busbar_contract::json::{self, JsonValueTrait as _};

const INFO: &str = "/api/v1/admin/info";

struct Answer {
    status: u16,
    /// Every response header but the per-request ones (`x-request-id`, `date`), sorted.
    headers: Vec<(String, String)>,
    challenge: Option<String>,
    request_id: Option<String>,
    body: json::Value,
}

async fn ask(admin: SocketAddr, method: reqwest::Method, path: &str, token: &str) -> Answer {
    ask_with(admin, method, path, token, None).await
}

async fn ask_with(
    admin: SocketAddr,
    method: reqwest::Method,
    path: &str,
    token: &str,
    body: Option<json::Value>,
) -> Answer {
    let mut request = reqwest::Client::new()
        .request(method, format!("http://{admin}{path}"))
        .header("authorization", format!("Bearer {token}"))
        .header("accept", "application/json");
    if let Some(body) = body {
        request = request
            .header("content-type", "application/json")
            .body(json::to_vec(&body).unwrap());
    }
    let response = request.send().await.unwrap();
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let status = response.status().as_u16();
    let challenge = header("www-authenticate");
    let request_id = header("x-request-id");
    let mut headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .filter(|(name, _)| !matches!(name.as_str(), "x-request-id" | "date"))
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();
    headers.sort();
    let bytes = response.bytes().await.unwrap();
    let body = json::parse_value(&bytes).unwrap_or_else(|_| json::json!(null));
    Answer {
        status,
        headers,
        challenge,
        request_id,
        body,
    }
}

/// Mint a key as the operator, as the signoff driver does: read-only admin when `admin`, else a
/// data-plane key with no admin grant. `(id, token, expires_at)`.
async fn mint(
    admin: SocketAddr,
    name: &str,
    admin_grant: bool,
    expires_in: Option<&str>,
) -> (String, String, u64) {
    let mut grant = json::json!({ "name": name });
    if admin_grant {
        grant["admin"] = json::json!({"scope": "read-only"});
    }
    if let Some(expires_in) = expires_in {
        grant["expires_in"] = json::json!(expires_in);
    }
    let minted = ask_with(
        admin,
        reqwest::Method::POST,
        "/api/v1/admin/keys",
        super::TOKEN,
        Some(grant),
    )
    .await;
    assert_eq!(minted.status, 201, "mint {name}: {}", minted.body);
    let id = minted.body["id"]
        .as_str()
        .expect("the mint names the key")
        .to_owned();
    let token = minted.body["token"]
        .as_str()
        .expect("the mint returns the credential once")
        .to_owned();
    assert!(token.starts_with("bbk_"), "a busbar-signed key credential");
    let expires_at = minted.body["expires_at"]
        .as_u64()
        .or_else(|| minted.body["expires_at"].as_str()?.parse().ok())
        .expect("the mint states the key's expiry");
    (id, token, expires_at)
}

async fn revoke(admin: SocketAddr, id: &str) {
    let revoked = ask(
        admin,
        reqwest::Method::POST,
        &format!("/api/v1/admin/keys/{id}/revoke"),
        super::TOKEN,
    )
    .await;
    assert_eq!(revoked.status, 200, "revoke {id}: {}", revoked.body);
}

/// Wait, on the node's own wall clock, until `expires_at` has passed.
async fn wait_past(expires_at: u64) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while busbar_kernel::store::now() <= expires_at {
        assert!(
            std::time::Instant::now() < deadline,
            "the key's expiry is within its requested lifetime"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// `token` with ONE character of its signature part changed: the same claims, a signature this
/// node did not make.
fn tampered(token: &str) -> String {
    let (head, signature) = token
        .rsplit_once('.')
        .expect("a signed key token has a signature");
    let mut signature: Vec<char> = signature.chars().collect();
    let at = signature.len() / 2;
    signature[at] = if signature[at] == 'A' { 'B' } else { 'A' };
    format!("{head}.{}", signature.into_iter().collect::<String>())
}

/// The door's 401, naming `reason`: status, banner, `code`, message, challenge and request id are
/// the frozen ones; only `error.reason` tells the endings apart.
fn assert_door(answer: &Answer, reason: &str, what: &str) {
    assert_eq!(answer.status, 401, "{what}: {}", answer.body);
    assert_eq!(answer.challenge.as_deref(), Some("Bearer"), "{what}");
    let envelope = &answer.body;
    assert_eq!(
        envelope["code"].as_str(),
        Some("BUSBAR-8102"),
        "{what}: {envelope}"
    );
    let error = &envelope["error"];
    assert_eq!(
        error["code"].as_str(),
        Some("unauthorized"),
        "{what}: {envelope}"
    );
    assert_eq!(
        error["message"].as_str(),
        Some("missing or invalid admin credential (Bearer)"),
        "{what}: {envelope}"
    );
    assert_eq!(
        error["retryable"].as_bool(),
        Some(false),
        "{what}: {envelope}"
    );
    assert!(
        answer.request_id.is_some(),
        "{what}: the answer carries an x-request-id"
    );
    assert_eq!(
        error["request_id"].as_str(),
        answer.request_id.as_deref(),
        "{what}: the body's request id is the header's"
    );
    assert_eq!(error["reason"].as_str(), Some(reason), "{what}: {envelope}");
}

/// The controls every named-reason case carries: the generic reason for a credential no key
/// holds, a wrong operator credential, and `refused` with its signature altered; and a named
/// answer's headers are exactly the generic answer's.
async fn assert_controls(admin: SocketAddr, refused: &str, named: &Answer, what: &str) {
    let unknown = ask(
        admin,
        reqwest::Method::GET,
        INFO,
        "bbk_not-a-key-this-node-minted",
    )
    .await;
    assert_door(
        &unknown,
        "credential_invalid",
        "a key credential no key holds",
    );
    let wrong = ask(admin, reqwest::Method::GET, INFO, "not-the-operator-token").await;
    assert_door(&wrong, "credential_invalid", "a wrong operator credential");
    let forged = ask(admin, reqwest::Method::GET, INFO, &tampered(refused)).await;
    assert_door(
        &forged,
        "credential_invalid",
        &format!("{what} with its signature altered"),
    );
    assert_eq!(
        named.headers, unknown.headers,
        "{what}: the named answer's headers are the generic answer's"
    );
}

/// A data-plane key (no `admin` grant) is no admin credential: `credential_invalid` on the admin
/// listener whether live, revoked or expired, so the admin door never says a data key exists.
async fn assert_data_key_is_invalid(admin: SocketAddr, ended: &str, token: &str) {
    let answer = ask(admin, reqwest::Method::GET, INFO, token).await;
    assert_door(
        &answer,
        "credential_invalid",
        &format!("a {ended} data key"),
    );
}

#[tokio::test]
async fn a_revoked_admin_key_is_answered_credential_revoked_on_the_admin_listener() {
    if super::isolated() {
        return;
    }
    let (served, _scratch) = super::served_admin(true).await;
    let admin = served.addr;

    let (id, token, _) = mint(admin, "reasons-revoked", true, None).await;
    let (data_id, data_token, _) = mint(admin, "reasons-revoked-data", false, None).await;
    let admitted = ask(admin, reqwest::Method::GET, INFO, &token).await;
    assert_eq!(
        admitted.status, 200,
        "the control: the minted key is admitted before it is revoked: {}",
        admitted.body
    );
    assert_data_key_is_invalid(admin, "live", &data_token).await;

    revoke(admin, &id).await;
    revoke(admin, &data_id).await;

    let refused = ask(admin, reqwest::Method::GET, INFO, &token).await;
    assert_door(&refused, "credential_revoked", "the revoked key");
    assert_controls(admin, &token, &refused, "the revoked key").await;
    assert_data_key_is_invalid(admin, "revoked", &data_token).await;
    served.stop().await;
}

#[tokio::test]
async fn an_expired_admin_key_is_answered_credential_expired_on_the_admin_listener() {
    if super::isolated() {
        return;
    }
    let (served, _scratch) = super::served_admin(true).await;
    let admin = served.addr;

    let (_, token, expires_at) = mint(admin, "reasons-expired", true, Some("5s")).await;
    let (_, data_token, data_expires_at) =
        mint(admin, "reasons-expired-data", false, Some("5s")).await;
    let admitted = ask(admin, reqwest::Method::GET, INFO, &token).await;
    assert_eq!(
        admitted.status, 200,
        "the control: the minted key is admitted before it expires: {}",
        admitted.body
    );
    assert_data_key_is_invalid(admin, "live", &data_token).await;

    wait_past(expires_at.max(data_expires_at)).await;

    let refused = ask(admin, reqwest::Method::GET, INFO, &token).await;
    assert_door(&refused, "credential_expired", "the expired key");
    assert_controls(admin, &token, &refused, "the expired key").await;
    assert_data_key_is_invalid(admin, "expired", &data_token).await;
    served.stop().await;
}
