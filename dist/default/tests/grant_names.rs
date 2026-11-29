// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The grant a key holds for a plane is named `allowed_<root term>`, the root term exactly as the
//! plane declares it, never pluralised by core (ARCH-DECISIONS 7, docs/configuration.md "The grant
//! rule"). Through the admin API, against the planes this distribution links:
//!
//! 1. a mint naming `allowed_<root term>` for each plane (`pools`, `tools`, `agents`, `decisions`,
//!    `streams`) is answered 201, and the minted key states that grant back under the same name;
//! 2. a mint naming any other spelling (a kind with `s` appended, a singular, a kind name, an
//!    empty term) is refused 400 and mints no key.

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

use busbar_contract::json::{json, JsonContainerTrait as _, Value};
use e2e_support::{Deployment, Node, Reply};

/// The root term of every plane this distribution links: its one grant is `allowed_<term>`.
const ROOT_TERMS: [&str; 5] = ["pools", "tools", "agents", "decisions", "streams"];

/// Spellings that are not a plane's grant name: the kind with `s` appended (the R30 fault), the
/// root term with `s` appended, a singular, a scope kind's own name, case, and an empty term.
const MISSPELT: [&str; 18] = [
    "allowed_streamss",
    "allowed_decisionss",
    "allowed_poolss",
    "allowed_toolss",
    "allowed_agentss",
    "allowed_stream",
    "allowed_decision",
    "allowed_pool",
    "allowed_tool",
    "allowed_agent",
    "allowed_streamings",
    "allowed_mcp_servers",
    "allowed_mcp_tools",
    "allowed_mcp_server",
    "allowed_Streams",
    "allowed_",
    "allowed_ streams",
    "allowedstreams",
];

fn boot(tag: &str) -> Node {
    Deployment::new(tag).boot()
}

/// Ask the admin API to mint a key `name` granted every item under the member `field`.
fn mint(node: &Node, name: &str, field: &str) -> Reply {
    let body = format!(r#"{{"name":"{name}","{field}":["*"]}}"#);
    let spec: Value = busbar_contract::json::parse_value(body.as_bytes())
        .unwrap_or_else(|_| panic!("the mint body is JSON: {body}"));
    node.operator("POST", "/api/v1/admin/keys", Some(&spec))
}

fn keys_listed(node: &Node) -> String {
    let listed = node.operator("GET", "/api/v1/admin/keys", None);
    assert_eq!(listed.status, 200, "the key list: {}", listed.text());
    listed.text()
}

#[test]
fn allowed_root_term_is_the_grant_name_of_every_plane() {
    let node = boot("grant-names");
    let mut failures = Vec::new();
    for term in ROOT_TERMS {
        let field = format!("allowed_{term}");
        let name = format!("granted-{term}");
        let reply = mint(&node, &name, &field);
        if reply.status != 201 {
            failures.push(format!(
                "{field}: answered {} {}",
                reply.status,
                reply.text()
            ));
            continue;
        }
        let minted = reply.json();
        if minted[field.as_str()] != json!(["*"]) {
            failures.push(format!(
                "{field}: the minted key does not state it: {minted}"
            ));
        }
        // The view states every loaded plane's grant (`[]` where the key holds none of it); any
        // other `allowed_*` member is a grant under a name no plane declares.
        let grant_names: Vec<String> = ROOT_TERMS.iter().map(|t| format!("allowed_{t}")).collect();
        let mut misnamed = Vec::new();
        let mut leaked = Vec::new();
        let members: Vec<(String, Value)> = minted
            .as_object()
            .map(|members| {
                members
                    .iter()
                    .map(|(member, value)| (member.to_string(), value.clone()))
                    .collect()
            })
            .unwrap_or_default();
        for (member, value) in members {
            if !member.starts_with("allowed_") || member == field {
                continue;
            }
            if !grant_names.contains(&member) {
                misnamed.push(member);
            } else if value != json!([]) {
                leaked.push(format!("{member}: {value}"));
            }
        }
        if !misnamed.is_empty() {
            failures.push(format!(
                "{field}: the minted key states a grant under another name {misnamed:?}: {minted}"
            ));
        }
        if !leaked.is_empty() {
            failures.push(format!(
                "{field}: the minted key holds another plane's grant it was not given {leaked:?}: {minted}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn allowed_misspellings_are_refused_and_mint_nothing() {
    let node = boot("grant-misspelt");
    let mut failures = Vec::new();
    for (index, field) in MISSPELT.iter().enumerate() {
        let name = format!("misspelt-{index}");
        let reply = mint(&node, &name, field);
        if reply.status != 400 {
            failures.push(format!(
                "{field:?}: answered {} {}",
                reply.status,
                reply.text()
            ));
        }
    }
    let listed = keys_listed(&node);
    for (index, misspelt) in MISSPELT.iter().enumerate() {
        let name = format!("\"misspelt-{index}\"");
        if listed.contains(&name) {
            failures.push(format!("{misspelt}: a key was minted"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
