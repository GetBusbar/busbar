// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Admin group writes through the real binary (GROUP-CREATE-PANIC): every group change is
//! published as a fresh configuration generation, never as a copy of the serving one. A group is
//! created (201), replaced, patched and deleted; a mint auto-provisions a leaf under it; every
//! refused change answers its coded error; and the node never panics and keeps answering the
//! operator after each publication.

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
use e2e_support::{Deployment, Node, Reply};

/// The node never panicked: an admin write that cannot be published is refused, not a crash.
fn assert_no_panic(node: &Node, after: &str) {
    let log = node.log();
    assert!(
        !log.contains("panicked") && !log.contains("dormant workers"),
        "the node panicked {after}:\n{log}"
    );
}

/// A refusal in the admin envelope: this status, a `BUSBAR-` code and an `error.code`.
fn assert_coded(reply: &Reply, status: u16, what: &str) {
    assert_eq!(reply.status, status, "{what}: {}", reply.text());
    let body = reply.json();
    assert!(
        body["code"]
            .as_str()
            .is_some_and(|code| code.starts_with("BUSBAR-")),
        "{what} carries a BUSBAR code: {}",
        reply.text()
    );
    assert!(
        body["error"]["code"].as_str().is_some(),
        "{what} carries the admin envelope's error code: {}",
        reply.text()
    );
}

/// The operator still reads keys: the admin chain serves under the newly published generation.
fn assert_operator_served(node: &Node, after: &str) {
    let keys = node.operator("GET", "/api/v1/admin/keys", None);
    assert_eq!(
        keys.status,
        200,
        "the operator is served {after}: {}",
        keys.text()
    );
}

/// A group is created (201), read, replaced, patched and deleted through the admin API.
#[test]
fn an_operator_creates_replaces_patches_and_deletes_a_group() {
    let node = Deployment::new("admin-groups").boot();

    let created = node.operator(
        "POST",
        "/api/v1/admin/groups",
        Some(&json!({ "name": "team-a", "config": {} })),
    );
    assert_no_panic(&node, "on group create");
    assert_eq!(
        created.status,
        201,
        "the operator creates a group: {}",
        created.text()
    );
    assert_eq!(
        created.json()["name"].as_str(),
        Some("team-a"),
        "the created group is answered: {}",
        created.text()
    );
    assert_operator_served(&node, "after the group create");
    let read = node.operator("GET", "/api/v1/admin/groups/team-a", None);
    assert_eq!(read.status, 200, "the group is read back: {}", read.text());

    let replaced = node.operator(
        "PUT",
        "/api/v1/admin/groups/team-a",
        Some(&json!({ "config": {} })),
    );
    assert_no_panic(&node, "on group replace");
    assert_eq!(
        replaced.status,
        200,
        "the operator replaces the group: {}",
        replaced.text()
    );
    let patched = node.operator(
        "PATCH",
        "/api/v1/admin/groups/team-a",
        Some(&json!({ "enabled": true })),
    );
    assert_no_panic(&node, "on group patch");
    assert_eq!(
        patched.status,
        200,
        "the operator patches the group: {}",
        patched.text()
    );

    let other = node.operator(
        "POST",
        "/api/v1/admin/groups",
        Some(&json!({ "name": "team-b", "config": {} })),
    );
    assert_eq!(
        other.status,
        201,
        "a second group is created: {}",
        other.text()
    );
    let deleted = node.operator("DELETE", "/api/v1/admin/groups/team-b", None);
    assert_no_panic(&node, "on group delete");
    assert_eq!(
        deleted.status,
        204,
        "the operator deletes the unbound group: {}",
        deleted.text()
    );
    let gone = node.operator("GET", "/api/v1/admin/groups/team-b", None);
    assert_eq!(
        gone.status,
        404,
        "the deleted group is gone: {}",
        gone.text()
    );
    assert_operator_served(&node, "after the group changes");
    assert_no_panic(&node, "after the group changes");
}

/// A mint naming a new group under an existing parent auto-provisions the leaf and binds the key.
#[test]
fn a_mint_auto_provisions_a_leaf_group() {
    let node = Deployment::new("admin-groups-provision").boot();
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

    let minted = node.operator(
        "POST",
        "/api/v1/admin/keys",
        Some(&json!({ "name": "provisioned", "group": "team-a-leaf", "parent": "team-a" })),
    );
    assert_no_panic(&node, "on the provisioning mint");
    assert_eq!(
        minted.status,
        201,
        "the mint auto-provisions its group: {}",
        minted.text()
    );
    let leaf = node.operator("GET", "/api/v1/admin/groups/team-a-leaf", None);
    assert_eq!(
        leaf.status,
        200,
        "the provisioned leaf group exists: {}",
        leaf.text()
    );
    assert_operator_served(&node, "after the provisioning mint");
}

/// Refused group changes answer their coded error, publish nothing and never panic.
#[test]
fn refused_group_changes_answer_a_coded_error() {
    let node = Deployment::new("admin-groups-refused").boot();

    let dangling = node.operator(
        "POST",
        "/api/v1/admin/groups",
        Some(&json!({ "name": "orphan", "config": { "parent": "no-such-group" } })),
    );
    assert_coded(&dangling, 400, "a group naming a missing parent");
    let absent = node.operator("GET", "/api/v1/admin/groups/orphan", None);
    assert_eq!(
        absent.status,
        404,
        "the refused group was not published: {}",
        absent.text()
    );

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
    node.mint(&json!({ "name": "bound", "group": "team-a" }));
    let bound = node.operator("DELETE", "/api/v1/admin/groups/team-a", None);
    assert_coded(&bound, 409, "deleting a group a key is bound to");
    let kept = node.operator("GET", "/api/v1/admin/groups/team-a", None);
    assert_eq!(kept.status, 200, "the bound group is kept: {}", kept.text());

    assert_operator_served(&node, "after the refusals");
    assert_no_panic(&node, "after the refusals");
}
