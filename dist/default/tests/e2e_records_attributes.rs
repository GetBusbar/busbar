// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RECORDS WIRE SPEAKS NO PLANE WORD (card ADMIN-RECORDS-KINDS, CONSOLE-API-GAPS #12; RULES
//! D.1, D.6: core has no models or pools, and the core admin wire speaks only the seven kinds).
//! A `/records` item names no `model` and no `pool` member of its own: those are the llm plane's
//! facts, declared by the plane at describe and served under the item's `attributes`, the facts
//! the plane's `/kinds` row lists in `record_attributes`. `provider` stays: providers are the core
//! connection library (D.4). The named `model=` filter is gone; the generic `attr.<name>=<value>`
//! filter, judged against the declared attributes, selects exactly the rows the record attributes
//! hold, the rows the old filter selected.
//!
//! Every fact asserted here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::common;
use crate::e2e_support;

use std::collections::BTreeSet;

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{chat_answer, post_json, Deployment, Key, Node, Scripted};

/// The model `e2e_support::llm` configures, and the pool over it.
const MODEL: &str = "test-model";
const POOL: &str = "e2e";
/// Calls named at the model, then at the pool.
const DIRECT: usize = 2;
const THROUGH_POOL: usize = 3;

/// The deployment: one keyless OpenAI provider on a loopback upstream (its plaintext accepted by
/// the operator, a key of `pools:`), the model [`MODEL`] on it, priced, and the pool [`POOL`]
/// over it.
fn llm(tag: &str, upstream: &Scripted) -> Deployment {
    Deployment::new(tag)
        .keyless_provider("mock", "openai", &upstream.url(""))
        .section(&format!(
            "pools:\n  models:\n    {MODEL}:\n      provider: mock\n  {POOL}:\n    members:\n      \
             - {{ model: {MODEL} }}\n  insecure_transport: {{ accept: plaintext, reason: \"loopback \
             scripted upstream\" }}\n  rate_card:\n{}  fees: {{ per_request: 0 }}\n",
            common::llm_card::lane(MODEL, 2000, 8000)
        ))
}

fn chat(model: &str) -> Vec<u8> {
    format!(r#"{{"model":"{model}","messages":[{{"role":"user","content":"ping"}}]}}"#).into_bytes()
}

/// One operator read on the admin listener, with its status and its body as JSON.
fn admin(node: &Node, path: &str) -> (u16, Value) {
    let reply = node.operator("GET", path, None);
    let body = busbar_contract::json::parse_value(&reply.body).unwrap_or_default();
    (reply.status, body)
}

/// One operator read answered 200.
fn admin_ok(node: &Node, path: &str) -> Value {
    let (status, body) = admin(node, path);
    assert_eq!(status, 200, "GET {path}: {body}");
    body
}

/// A booted llm node, a key granted every pool, and its traffic sent: [`DIRECT`] calls named at
/// the model, [`THROUGH_POOL`] at the pool, every one served.
fn served_node(tag: &str) -> (Scripted, Node, Key) {
    let upstream = Scripted::start(200, &chat_answer(7, 3));
    let node = llm(tag, &upstream).boot();
    let key = node.mint(&json!({ "name": tag, "allowed_pools": ["*"] }));
    for (model, calls) in [(MODEL, DIRECT), (POOL, THROUGH_POOL)] {
        for call in 0..calls {
            let reply = post_json(node.data, "/v1/chat/completions", &key.token, &chat(model));
            assert_eq!(
                reply.status,
                200,
                "call {call} to `{model}` is served: {}",
                reply.text()
            );
        }
    }
    (upstream, node, key)
}

/// The key's records as JSON, once all its units have settled.
fn records(node: &Node, key: &Key) -> Vec<Value> {
    node.settled(key, DIRECT + THROUGH_POOL)
        .iter()
        .map(|record| {
            busbar_contract::json::parse_value(record.to_string().as_bytes())
                .expect("a record is JSON")
        })
        .collect()
}

/// The records a filtered read of the key's records returns, by `seq`.
fn seqs(node: &Node, key: &Key, filter: &str) -> BTreeSet<String> {
    let page = admin_ok(
        node,
        &format!("/api/v1/admin/records?key={}&limit=1000&{filter}", key.id),
    );
    page["items"]
        .as_array()
        .unwrap_or_else(|| panic!("a records page has items: {page}"))
        .iter()
        .map(|record| record["seq"].as_str().expect("a record's seq").to_owned())
        .collect()
}

/// The `/kinds` row of the plane whose root term is `pools` (the llm plane's).
fn llm_kind_row(node: &Node) -> Value {
    let kinds = admin_ok(node, "/api/v1/admin/kinds?category=plane");
    kinds["items"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["root_term"] == "pools"))
        .cloned()
        .unwrap_or_else(|| panic!("no plane kind declares the root term `pools`: {kinds}"))
}

/// The attribute names a record of the kind carries: its `record_attributes` properties.
fn declared(kind_row: &Value) -> BTreeSet<String> {
    kind_row["record_attributes"]["properties"]
        .as_object()
        .map(|properties| properties.iter().map(|(name, _)| name.to_owned()).collect())
        .unwrap_or_default()
}

/// The subject of a record's lane: what follows the plane key (and U+001F) in `target`, or the
/// whole lane.
fn subject(record: &Value) -> String {
    let target = record["target"]
        .as_str()
        .unwrap_or_else(|| panic!("a served record names its lane: {record}"));
    target
        .rsplit_once('\u{1f}')
        .map_or(target, |(_, s)| s)
        .to_owned()
}

mod e2e_records_attributes {
    use super::*;

    /// An llm unit's record names no `model` or `pool` member: the plane declares both as record
    /// attributes, and the record carries them, opaque, under `attributes`.
    #[test]
    fn an_llm_record_carries_model_and_pool_as_the_planes_declared_attributes() {
        let (_upstream, node, key) = served_node("records-attrs");

        let kind_row = llm_kind_row(&node);
        let facts = declared(&kind_row);
        assert_eq!(
            facts,
            BTreeSet::from(["model".to_owned(), "pool".to_owned()]),
            "the llm plane declares `model` and `pool` as the facts its records carry: {kind_row}"
        );
        for name in &facts {
            assert_eq!(
                kind_row["record_attributes"]["properties"][name]["type"], "string",
                "a record attribute is the plane's text: {kind_row}"
            );
        }

        let records = records(&node, &key);
        assert_eq!(records.len(), DIRECT + THROUGH_POOL, "{records:?}");
        let mut through_pool = 0;
        for record in &records {
            for core_named in ["model", "pool"] {
                assert!(
                    record.get(core_named).is_none(),
                    "a record has no core `{core_named}` member (D.6): {record}"
                );
            }
            assert!(
                record["provider"].is_str() || record["provider"].is_null(),
                "`provider` stays a core member (the providers library, D.4): {record}"
            );
            let attributes = record["attributes"]
                .as_object()
                .unwrap_or_else(|| panic!("a record states its attributes: {record}"));
            let held: BTreeSet<String> =
                attributes.iter().map(|(name, _)| name.to_owned()).collect();
            assert!(
                held.is_subset(&facts) && held.contains("model"),
                "a record carries only the declared attributes, `model` always: {record}"
            );
            assert_eq!(
                attributes["model"].as_str(),
                Some(subject(record).as_str()),
                "`model` is the member that served the unit, the subject of its lane: {record}"
            );
            if attributes.get(&"pool").and_then(Value::as_str) == Some(POOL) {
                through_pool += 1;
            }
        }
        assert!(
            through_pool >= THROUGH_POOL,
            "every call named at the pool carries it as its `pool` attribute: {records:?}"
        );
    }

    /// The generic `attr.<name>=` filter selects exactly the records whose attribute holds the
    /// value (the rows the old `model=` filter selected: the lane's subject); an undeclared
    /// attribute and the removed named filter are refused, never read as no filter.
    #[test]
    fn the_attribute_filter_selects_the_rows_the_attributes_hold() {
        let (_upstream, node, key) = served_node("records-attr-filter");
        let records = records(&node, &key);
        let all = seqs(&node, &key, "");
        assert_eq!(all.len(), records.len(), "{records:?}");

        let holding = |name: &str, value: &str| -> BTreeSet<String> {
            records
                .iter()
                .filter(|record| record["attributes"][name].as_str() == Some(value))
                .map(|record| record["seq"].as_str().expect("a seq").to_owned())
                .collect()
        };
        let by_subject: BTreeSet<String> = records
            .iter()
            .filter(|record| subject(record) == MODEL)
            .map(|record| record["seq"].as_str().expect("a seq").to_owned())
            .collect();
        assert_eq!(
            by_subject.len(),
            DIRECT + THROUGH_POOL,
            "the one model served every call: {records:?}"
        );
        let by_model = seqs(&node, &key, &format!("attr.model={MODEL}"));
        assert_eq!(by_model, holding("model", MODEL), "{records:?}");
        assert_eq!(
            by_model, by_subject,
            "`attr.model=` selects the rows the old `model=` filter did (the lane's subject)"
        );
        let by_pool = seqs(&node, &key, &format!("attr.pool={POOL}"));
        assert_eq!(by_pool, holding("pool", POOL), "{records:?}");
        assert!(by_pool.len() >= THROUGH_POOL, "{records:?}");
        assert!(
            seqs(&node, &key, "attr.model=no-such-model").is_empty(),
            "an attribute filter no record holds selects nothing"
        );

        for refused in ["attr.nonesuch=x", "model=test-model", "pool=e2e", "attr.=x"] {
            let (status, body) = admin(
                &node,
                &format!("/api/v1/admin/records?key={}&{refused}", key.id),
            );
            let code = body["error"]["code"]
                .as_str()
                .or_else(|| body["code"].as_str());
            assert_eq!(
                (status, code),
                (400, Some("invalid_request")),
                "`{refused}` is refused, never read as no filter: {body}"
            );
        }
    }

    /// The served admin document describes the same wire: `UnitRecord` declares no `model` or
    /// `pool` member, and `GET /records` declares no `model` filter.
    #[test]
    fn the_served_document_names_no_model_or_pool_on_the_records_wire() {
        let upstream = Scripted::start(200, &chat_answer(1, 1));
        let node = llm("records-doc", &upstream).boot();
        let document = admin_ok(&node, "/api/v1/admin/openapi.json");
        let record = &document["components"]["schemas"]["UnitRecord"];
        assert!(record.is_object(), "the document declares UnitRecord");
        for name in ["model", "pool"] {
            assert!(
                record["properties"].get(name).is_none(),
                "UnitRecord declares no `{name}` member: {record}"
            );
            assert!(
                !record["required"]
                    .as_array()
                    .is_some_and(|required| required.iter().any(|r| r == name)),
                "UnitRecord requires no `{name}` member: {record}"
            );
        }
        assert!(
            record["properties"]["provider"].is_object()
                && record["properties"]["attributes"].is_object(),
            "UnitRecord keeps `provider` and `attributes`: {record}"
        );
        let parameters = document["paths"]["/api/v1/admin/records"]["get"]["parameters"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(!parameters.is_empty(), "GET /records declares its query");
        let names: Vec<&str> = parameters
            .iter()
            .filter_map(|parameter| parameter["name"].as_str())
            .collect();
        assert!(
            !names.contains(&"model") && !names.contains(&"pool"),
            "GET /records declares no named plane filter: {names:?}"
        );
    }
}
