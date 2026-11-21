// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin chain an operator sets with `PUT /admin-auth` stays the chain (audit P2-C4), through
//! the real binary. Every later configuration change is built from the files and the Store
//! overlay: a group write, or a key mint that auto-provisions its group, must never rebuild the
//! admin chain the operator replaced, which would silently re-admit a credential the operator
//! shut out.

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
