// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Usage, record, and audit read routes over [`busbar_engine::audit::Ledger`].

use busbar_engine::audit::RecordErr;
use busbar_engine::Node;
use busbar_host::carriers::Request;
use busbar_plugin_sdk::records::Records;

use crate::Answer;

busbar_engine::impl_one! {
    fn page_answer(res: Result<String, (&'static str, String)>) -> Answer { match res { Ok(p) => Answer::new(200, p), Err((r @ ("store_unavailable" | "price_history_corrupt"), m)) => Answer::refuse(503, r, m), Err((r @ ("unpriced_class" | "cursor_capacity" | "cursor_key_unshared"), m)) => Answer::conflict(r, m), Err(("cursor_expired", o)) => Answer::refuse_details(410, "cursor_expired", "cursor is no longer retained", format!(r#"{{"oldest_available":{}}}"#, crate::quote(&o))), Err((r, m)) => Answer::refuse(400, r, m) } }
    pub(crate) fn record_err_answer(err: RecordErr) -> Answer { match err { RecordErr::Malformed(m) => Answer::bad("malformed_cursor", m), RecordErr::InvalidQuery(m) => Answer::bad("invalid_query_value", m), RecordErr::UnknownAttribute(a) => Answer::refuse_details(400, "invalid_query_value", "an attribute filter names a fact no plane declares its records carry", format!(r#"{{"attribute":{}}}"#, crate::quote(&a))), RecordErr::Mismatch { cursor_node_id } => Answer::refuse_details(400, "cursor_mismatch", "the cursor belongs to another node", format!(r#"{{"cursor_node_id":{}}}"#, crate::quote(&cursor_node_id))), RecordErr::Expired { oldest } => Answer::refuse_details(410, "cursor_expired", "cursor is no longer retained", format!(r#"{{"oldest_available":{}}}"#, crate::quote(&oldest))) } }
    fn record_page_answer(res: Result<String, RecordErr>) -> Answer { res.map_or_else(record_err_answer, |p| Answer::new(200, p)) }

pub(crate) async fn route(node: &Node, route: &str, request: &Request) -> Option<Answer> {
    let ledger = node.ledger();
    let query = crate::query_of(Records::new(&request.head));
    match route {
        "/verify" => return Some(Answer::new(200, ledger.verify())),
        "/ledger/checkpoints" => return Some(Answer::new(200, r#"{"checkpoints":[]}"#)),
        "/ledger/migration" => {
            return Some(Answer::new(200, r#"{"migrated":false,"marker":null}"#));
        }
        "/ledger/reconciliation" => return Some(page_answer(ledger.try_ledger_reconciliation())),
        "/ledger/totals" => return Some(page_answer(ledger.try_ledger_totals())),
        "/usage" => {
            let name_of = |id: &str| node.keys().name_of(id);
            let store = node.store().map(std::sync::Arc::as_ref);
            return Some(page_answer(
                ledger.usage_query(store, query, &name_of).await,
            ));
        }
        "/audit/keys" => {
            let (limit, cursor) = match crate::parse_page_query(query, "k1.audit-keys..", 200, &[]) {
                Ok(v) => v,
                Err(e) => return Some(e),
            };
            return Some(Answer::new(200, ledger.audit_keys_page(limit, cursor.as_deref())));
        }
        "/audit/head" if query == "view=drain" => return Some(Answer::new(200, ledger.audit_drain())),
        "/audit/head" => return Some(Answer::new(200, ledger.audit_head())),
        "/audit/range" => {
            return Some(page_answer(
                ledger
                    .audit_range(query)
                    .await
                    .map_err(|(r, m)| (r, m.to_owned())),
            ));
        }
        "/audit" => {
            let raw_hdr = crate::raw_header(Records::new(&request.head), "x-busbar-cursor");
            let qcur = query.split('&').find_map(|p| p.strip_prefix("cursor="));
            if raw_hdr.is_some() && qcur.is_some() { return Some(Answer::bad("malformed_cursor", "send the pagination cursor in `cursor` or `X-Busbar-Cursor`, not both")); }
            if qcur.is_some_and(|v| v.len() > 2048) { return Some(Answer::bad("malformed_cursor", "a pagination cursor longer than 2048 bytes must use `X-Busbar-Cursor`")); }
            let hdr = match raw_hdr {
                Some(b) if b.len() > 11 * 1024 + 512 => return Some(Answer::bad("malformed_cursor", "cursor exceeds X-Busbar-Cursor 11.5 KiB limit")),
                Some(b) => match std::str::from_utf8(b) { Ok(s) => Some(s), Err(_) => return Some(Answer::bad("malformed_cursor", "X-Busbar-Cursor must be valid UTF-8")) },
                None => None,
            };
            let eff = match hdr {
                Some(c) => { let e = c.replace('%', "%25").replace('&', "%26").replace('=', "%3D"); if query.is_empty() { format!("cursor={e}") } else { format!("{query}&cursor={e}") } }
                None => query.to_owned(),
            };
            if let Some(raw) = crate::query_param(&eff, "wait") {
                match raw.parse::<u64>() {
                    Ok(n @ 1..=30) => return Some(page_answer(ledger.audit_wait(&eff, n).await)),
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
            return Some(page_answer(ledger.audit_checked_async(&eff).await));
        }
        "/records" => {
            if let Some(raw) = crate::query_param(query, "wait") {
                match raw.parse::<u64>() {
                    Ok(n @ 1..=30) => {
                        return Some(record_page_answer(
                            ledger.records_wait_checked(query, n).await,
                        ));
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
            return Some(record_page_answer(ledger.records_checked(query)));
        }
        _ => {}
    }
    if let Some(g) = route
        .strip_prefix("/groups/")
        .and_then(|r| r.strip_suffix("/usage"))
    {
        return Some(match ledger.try_group_usage(g) {
            Ok(Some(u)) => Answer::new(200, u),
            Ok(None) => Answer::refuse(404, "unknown_resource", format!("group `{g}` not found")),
            Err(e) => page_answer(Err(e)),
        });
    }
    let id = route.strip_prefix("/keys/")?.strip_suffix("/usage")?;
    Some(match node.keys().get(id) {
        Some(key) => page_answer(ledger.try_key_usage(id, key.group.as_deref())),
        None => Answer::refuse(404, "unknown_resource", format!("key `{id}` not found")),
    })
}
}
