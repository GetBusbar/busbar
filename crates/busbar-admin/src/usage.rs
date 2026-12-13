// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The money reads (rc1's `GET /usage`, `/records`, `/audit`, `/keys/{id}/usage` and `/groups/{name}/usage`): the node's ledger
//! ([`busbar_engine::audit::Ledger`]) in rc1's shapes.

use busbar_engine::Node;
use busbar_host::carriers::Request;
use busbar_host::kinds::method_and_target;
use busbar_plugin_sdk::records::Records;

use crate::Answer;

/// The answer to the read `route` (the path below the mount), when it is a money read.
/// `GET /audit/range` (its `query`): one page, which may be scanned from the node's journal.
pub(crate) async fn range(node: &Node, query: &str) -> Answer {
    match node.ledger().audit_range(query).await {
        Ok(page) => Answer::new(200, page),
        Err((reason, message)) => Answer::refuse(400, reason, message),
    }
}

/// `GET /records?wait=N` (its `query`): long-polls up to `wait_secs` for matching sealed records.
pub(crate) async fn records_wait(node: &Node, query: &str, wait_secs: u64) -> Answer {
    match node.ledger().records_wait(query, wait_secs).await {
        Ok(page) => Answer::new(200, page),
        Err((reason, message)) => Answer::refuse(400, reason, message),
    }
}

pub(crate) fn route(node: &Node, route: &str, request: &Request) -> Option<Answer> {
    let ledger = node.ledger();
    match route {
        "/verify" => return Some(Answer::new(200, ledger.verify())),
        // This node seals no ledger checkpoint (the memory store).
        "/ledger/checkpoints" => return Some(Answer::new(200, r#"{"checkpoints":[]}"#)),
        _ => {}
    }
    if route == "/usage" {
        let name_of = |id: &str| node.keys().get(id).map(|key| key.name);
        return Some(Answer::new(200, ledger.usage(&name_of)));
    }
    let (_, target) = method_and_target(Records::new(&request.head));
    let query = target.split_once('?').map_or("", |(_, query)| query);
    // The audit chain's three reads: the verifying key, the tip, and a range of lines with their stamps.
    match route {
        "/audit/keys" => return Some(Answer::new(200, ledger.audit_keys())),
        "/audit/head" => return Some(Answer::new(200, ledger.audit_head())),
        // The range read may scan the journal: it is answered on the admin listener's task (an asynchronous read).
        "/audit/range" => {
            return Some(Answer::streamed(crate::streams::Feed::Range {
                query: query.to_owned(),
            }))
        }
        _ => {}
    }
    if route == "/audit" {
        let header_cursor = crate::header(Records::new(&request.head), "x-busbar-cursor");
        let effective = match header_cursor {
            Some(cursor) if !query.split('&').any(|p| p.starts_with("cursor=")) => {
                if query.is_empty() {
                    format!("cursor={cursor}")
                } else {
                    format!("{query}&cursor={cursor}")
                }
            }
            _ => query.to_owned(),
        };
        return Some(match ledger.audit(&effective) {
            Ok(page) => Answer::new(200, page),
            Err((reason, message)) => Answer::refuse(400, reason, message),
        });
    }
    if route == "/records" {
        if let Some(wait_val) = query
            .split('&')
            .filter_map(|p| p.split_once('='))
            .find_map(|(k, v)| (k == "wait").then_some(v))
        {
            match wait_val.parse::<u64>() {
                Ok(n) if (1..=30).contains(&n) => {
                    return Some(Answer::streamed(crate::streams::Feed::RecordsWait {
                        query: query.to_owned(),
                        wait_secs: n,
                    }));
                }
                Ok(0) => {}
                _ => {
                    return Some(Answer::refuse(
                        400,
                        "invalid_query_value",
                        "wait: expected 0..30 seconds",
                    ));
                }
            }
        }
        return Some(match ledger.records(query) {
            Ok(page) => Answer::new(200, page),
            Err((reason, message)) => Answer::refuse(400, reason, message),
        });
    }
    if let Some(group) = route
        .strip_prefix("/groups/")
        .and_then(|rest| rest.strip_suffix("/usage"))
    {
        return Some(ledger.group_usage(group).map_or_else(
            || {
                Answer::refuse(
                    404,
                    "unknown_resource",
                    format!("group `{group}` not found"),
                )
            },
            |usage| Answer::new(200, usage),
        ));
    }
    let id = route.strip_prefix("/keys/")?.strip_suffix("/usage")?;
    Some(match node.keys().get(id) {
        Some(key) => Answer::new(200, ledger.key_usage(id, key.group.as_deref())),
        None => Answer::refuse(404, "unknown_resource", format!("key `{id}` not found")),
    })
}
