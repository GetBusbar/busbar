// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The money reads (rc1's `GET /usage`, `/records`, `/audit`, `/keys/{id}/usage` and `/groups/{name}/usage`): the node's ledger
//! ([`busbar_engine::audit::Ledger`]) in rc1's shapes.

use busbar_engine::Node;
use busbar_host::carriers::Request;
use busbar_plugin_sdk::records::Records;

use crate::Answer;

busbar_engine::impl_one! {
    fn page_answer(res: Result<String, (&'static str, &'static str)>) -> Answer { match res { Ok(page) => Answer::new(200, page), Err(("store_unavailable", m)) => Answer::refuse(503, "store_unavailable", m), Err((r, m)) => Answer::refuse(400, r, m) } }
}

/// `GET /audit/range` (its `query`): one page, which may be scanned from the node's journal.
pub(crate) async fn range(node: &Node, query: &str) -> Answer {
    page_answer(node.ledger().audit_range(query).await)
}

/// `GET /records?wait=N` (its `query`): long-polls up to `wait_secs` for matching sealed records.
pub(crate) async fn records_wait(node: &Node, query: &str, wait_secs: u64) -> Answer {
    page_answer(node.ledger().records_wait(query, wait_secs).await)
}

/// `GET /audit?wait=N` (its `query`): long-polls up to `wait_secs` for matching audit rows.
pub(crate) async fn audit_wait(node: &Node, query: &str, wait_secs: u64) -> Answer {
    page_answer(node.ledger().audit_wait(query, wait_secs).await)
}

pub(crate) async fn route(node: &Node, route: &str, request: &Request) -> Option<Answer> {
    let ledger = node.ledger();
    let query = crate::query_of(Records::new(&request.head));
    match route {
        "/verify" => return Some(Answer::new(200, ledger.verify())),
        "/ledger/checkpoints" => return Some(Answer::new(200, r#"{"checkpoints":[]}"#)),
        "/ledger/migration" => {
            return Some(Answer::new(200, r#"{"migrated":false,"marker":null}"#));
        }
        "/ledger/reconciliation" => return Some(Answer::new(200, ledger.ledger_reconciliation())),
        "/ledger/totals" => return Some(Answer::new(200, ledger.ledger_totals())),
        "/usage" => {
            let name_of = |id: &str| node.keys().get(id).map(|k| k.name);
            let store = node.store().map(std::sync::Arc::as_ref);
            return Some(page_answer(
                ledger.usage_query(store, query, &name_of).await,
            ));
        }
        "/audit/keys" => return Some(Answer::new(200, ledger.audit_keys())),
        "/audit/head" => return Some(Answer::new(200, ledger.audit_head())),
        "/audit/range" => {
            return Some(Answer::streamed(crate::streams::Feed::Range {
                query: query.to_owned(),
            }))
        }
        "/audit" => {
            let cur = crate::header(Records::new(&request.head), "x-busbar-cursor")
                .filter(|_| !query.split('&').any(|p| p.starts_with("cursor=")));
            let eff = match cur {
                Some(c) if query.is_empty() => format!("cursor={c}"),
                Some(c) => format!("{query}&cursor={c}"),
                None => query.to_owned(),
            };
            if let Some(raw) = crate::query_param(&eff, "wait") {
                match raw.parse::<u64>() {
                    Ok(n @ 1..=30) => {
                        return Some(Answer::streamed(crate::streams::Feed::AuditWait {
                            query: eff,
                            wait_secs: n,
                        }))
                    }
                    Ok(0) => {}
                    _ => {
                        return Some(Answer::refuse(
                            400,
                            "invalid_query_value",
                            "wait: expected 0..30 seconds",
                        ))
                    }
                }
            }
            return Some(page_answer(ledger.audit(&eff)));
        }
        "/records" => {
            if let Some(raw) = crate::query_param(query, "wait") {
                match raw.parse::<u64>() {
                    Ok(n @ 1..=30) => {
                        return Some(Answer::streamed(crate::streams::Feed::RecordsWait {
                            query: query.to_owned(),
                            wait_secs: n,
                        }))
                    }
                    Ok(0) => {}
                    _ => {
                        return Some(Answer::refuse(
                            400,
                            "invalid_query_value",
                            "wait: expected 0..30 seconds",
                        ))
                    }
                }
            }
            return Some(page_answer(ledger.records(query)));
        }
        _ => {}
    }
    if let Some(g) = route
        .strip_prefix("/groups/")
        .and_then(|r| r.strip_suffix("/usage"))
    {
        return Some(ledger.group_usage(g).map_or_else(
            || Answer::refuse(404, "unknown_resource", format!("group `{g}` not found")),
            |u| Answer::new(200, u),
        ));
    }
    let id = route.strip_prefix("/keys/")?.strip_suffix("/usage")?;
    Some(match node.keys().get(id) {
        Some(key) => Answer::new(200, ledger.key_usage(id, key.group.as_deref())),
        None => Answer::refuse(404, "unknown_resource", format!("key `{id}` not found")),
    })
}
