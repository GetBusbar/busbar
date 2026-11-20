// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin chain an operator sets with `PUT /admin-auth` stays the chain (audit P2-C4), through
//! the real binary. Every later configuration change is built from the files and the Store
//! overlay: a group write, or a key mint that auto-provisions its group, must never rebuild the
//! admin chain the operator replaced, which would silently re-admit a credential the operator
//! shut out. A self-serve sign-in that provisions its user group is served on the native binary.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

mod common;
mod e2e_support;

use busbar_contract::json::{json, JsonValueTrait as _};
use e2e_support::{bearer, send, Deployment, Key, Node, Reply};

/// One admin request carrying this bearer.
fn admin_as(node: &Node, token: &str, method: &str, path: &str) -> Reply {
    let authorization = bearer(token);
    send(
        node.admin,
        method,
        path,
        &[("Authorization", authorization.as_str())],
        b"",
    )
}

/// A node whose admin chain is `[admin-tokens, keys]`, with a full-scope admin key the operator
/// minted and the key served on the admin listener.
fn node_with_admin_key(tag: &str) -> (Node, Key) {
    let node = Deployment::new(tag)
        .admin_auth("[admin-tokens, keys]")
        .boot();
    let key = node.mint(&json!({ "name": "console", "admin": { "scope": "full" } }));
    let served = admin_as(&node, &key.token, "GET", "/api/v1/admin/keys");
    assert_eq!(
        served.status,
        200,
        "the admin key is served under the booted chain: {}",
        served.text()
    );
    (node, key)
}

/// The operator narrows the admin chain to `[admin-tokens]`: the admin key is shut out.
fn narrow_the_chain(node: &Node, key: &Key) {
    let put = node.operator(
        "PUT",
        "/api/v1/admin/admin-auth",
        Some(&json!({ "admin_auth": ["admin-tokens"] })),
    );
    assert_eq!(
        put.status,
        200,
        "the operator narrows its chain: {}",
        put.text()
    );
    assert_shut_out(node, key, "right after PUT /admin-auth");
}

/// The chain in force is still `[admin-tokens]` and the admin key is still refused.
fn assert_chain_kept(node: &Node, key: &Key, after: &str) {
    let read = node.operator("GET", "/api/v1/admin/admin-auth", None);
    assert_eq!(
        read.status,
        200,
        "the operator reads admin-auth {after}: {}",
        read.text()
    );
    assert_eq!(
        read.json()["modules"],
        json!(["admin-tokens"]),
        "the chain PUT /admin-auth set is still in force {after}: {}",
        read.text()
    );
    assert_shut_out(node, key, after);
}

fn assert_shut_out(node: &Node, key: &Key, after: &str) {
    let refused = admin_as(node, &key.token, "GET", "/api/v1/admin/keys");
    assert_eq!(
        refused.status,
        401,
        "the admin key the narrowed chain shut out stays refused {after}: {}",
        refused.text()
    );
}

/// A group write after `PUT /admin-auth` keeps the chain the operator set.
#[test]
fn a_group_write_keeps_the_admin_chain_put_admin_auth_set() {
    let (node, key) = node_with_admin_key("live-chain-group-write");
    narrow_the_chain(&node, &key);

    let created = node.operator(
        "POST",
        "/api/v1/admin/groups",
        Some(&json!({ "name": "team-a", "config": {} })),
    );
    assert_eq!(
        created.status,
        201,
        "the operator creates a group: {}",
        created.text()
    );
    assert_chain_kept(&node, &key, "after a group write");
}

/// A key mint that auto-provisions its group after `PUT /admin-auth` keeps the chain the operator
/// set.
#[test]
fn a_mint_auto_provision_keeps_the_admin_chain_put_admin_auth_set() {
    let (node, key) = node_with_admin_key("live-chain-provision");
    let parent = node.operator(
        "POST",
        "/api/v1/admin/groups",
        Some(&json!({ "name": "team-a", "config": {} })),
    );
    assert_eq!(
        parent.status,
        201,
        "the parent group is created: {}",
        parent.text()
    );
    narrow_the_chain(&node, &key);

    let minted = node.operator(
        "POST",
        "/api/v1/admin/keys",
        Some(&json!({ "name": "provisioned", "group": "team-a-leaf", "parent": "team-a" })),
    );
    assert_eq!(
        minted.status,
        201,
        "the mint auto-provisions its group: {}",
        minted.text()
    );
    assert_eq!(
        minted.json()["group_provisioned"],
        json!(true),
        "the mint reports it created the leaf: {}",
        minted.text()
    );
    assert_chain_kept(&node, &key, "after a mint auto-provision");
}

/// A self-serve sign-in (`POST /auth/token`) whose user group does not exist yet provisions it
/// under its team and issues the key, on the native binary.
#[test]
fn a_self_serve_sign_in_provisions_its_user_group_on_the_native_binary() {
    const AUDIENCE: &str = "api://admin-live-state";
    common::credentials::issuer();
    let images = std::env::temp_dir().join(format!(
        "busbar-e2e-live-state-idp-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    let plugins = images.join("plugins");
    std::fs::create_dir_all(&plugins).expect("the plugins directory");
    let library = common::plugins::token_verifier_cdylib_path().unwrap_or_else(|| {
        common::plugins::missing(
            "pinned token-verifying `kind: auth` plugin's",
            common::plugins::BUILD_PINNED,
        )
    });
    let manifest =
        common::plugins::native_manifest("auth", &library, common::plugins::FIXTURE_PUBLISHER);
    let module = manifest.name.clone();
    let image = std::fs::read(&library).expect("the token-verifying image reads");
    std::fs::write(
        plugins.join(format!("{module}.tar.gz")),
        common::plugins::signed(
            &common::credentials::harness_release_key(),
            manifest,
            &image,
        ),
    )
    .expect("stage the signed token-verifying archive");
    // JSON is flow YAML: the provider's settings are written as their JSON object.
    let settings = serde_json::Value::Object(common::credentials::settings(AUDIENCE)).to_string();

    let node = Deployment::new("live-state-self-serve")
        .identity(
            "corp",
            &format!("{{ module: {module}, settings: {settings} }}"),
        )
        .chain("[keys, corp]")
        .auth_lines("  role_bindings:\n    corp:\n      eng: { group: team }\n")
        .section(&format!(
            "plugins: {}\n",
            common::plugins::trusted_config_document(&plugins)
        ))
        // The test IdP is a loopback JWKS: the private-address refusal is off for it.
        .section("outbound:\n  block_private_addresses: false\n")
        .section("groups:\n  team: { child_default: { limits: [{ budget: 500, per: month }] } }\n")
        .env(
            common::credentials::HARNESS_FIRST_PARTY_KEY_ENV,
            &common::credentials::harness_release_key_hex(),
        )
        .boot();

    let token = common::credentials::token_for("sam", &["eng"], AUDIENCE);
    let authorization = bearer(&token);
    let issued = send(
        node.data,
        "POST",
        "/auth/token",
        &[("Authorization", authorization.as_str())],
        b"",
    );
    assert_eq!(
        issued.status,
        200,
        "the self-serve sign-in provisions its user group and issues its key: {}",
        issued.text()
    );
    let body = issued.json();
    let group = body["group"]
        .as_str()
        .unwrap_or_else(|| panic!("the issued key states its group: {}", issued.text()))
        .to_owned();
    assert!(
        group.starts_with("user:"),
        "the key charges through its own user group: {}",
        issued.text()
    );
    let leaf = node.operator("GET", &format!("/api/v1/admin/groups/{group}"), None);
    assert_eq!(
        leaf.status,
        200,
        "the provisioned user group is published: {}",
        leaf.text()
    );
    assert_eq!(
        leaf.json()["parent"].as_str(),
        Some("team"),
        "the user group is provisioned under its team: {}",
        leaf.text()
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&images);
}
