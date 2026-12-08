// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SECURITY (COMPLIANCE L2, the catalog): core mounts the plane's catalog routes and lists only
//! what the caller's key may see among its pools. Through the real binary, a key scoped to one
//! pool never sees a pool it was not granted, nor a model only such a pool routes, on any of the
//! three catalog routes (`GET /v1/models`, `GET /v1beta/models`, `GET /v1/models/{id}`); every
//! name it is shown is one it can call, and every name it is not shown is refused before a far
//! end is dialled. An open key, on the same node, sees the withheld names: their absence from the
//! scoped listing is the scope's doing, not the deployment's. A key that holds no pool grant at all
//! (no grant, or only other planes' grants) is refused 403 on every catalog route: a listing's walk
//! kind is judged before the plane renders, as on every kinded route (deny by default).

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

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{bearer, chat_answer, post_json, send, Deployment, Key, Node, Reply, Scripted};

/// The pool the scoped key is granted and the model only it routes.
const GRANTED_POOL: &str = "granted-pool";
const GRANTED_MODEL: &str = "granted-model";
/// The pool the scoped key is not granted and the model only it routes. No granted name contains
/// [`WITHHELD`], so a listing that carries the substring anywhere has leaked one of them.
const WITHHELD_POOL: &str = "withheld-pool";
const WITHHELD_MODEL: &str = "withheld-model";
const WITHHELD: &str = "withheld";

/// One `pools.rate_card:` entry: the model priced per token, every declared class at the figure
/// 1.5.5 billed it at (`common::llm_card`), so a call is never refused for want of a price (a
/// refusal here must be the scope's).
fn rate_entry(model: &str) -> String {
    common::llm_card::lane(model, 1, 1)
}

/// Two pools over one keyless loopback provider, each routing its own model; an open key (granted
/// every pool) and a key scoped to the granted pool, both minted by the operator through the
/// admin API.
fn scoped_node(tag: &str, upstream: &Scripted) -> (Node, Key, Key) {
    let node = Deployment::new(tag)
        .keyless_provider("mock", "openai", &upstream.url(""))
        .section(&format!(
            "pools:\n  models:\n    {GRANTED_MODEL}:\n      provider: mock\n    \
             {WITHHELD_MODEL}:\n      provider: mock\n  \
             {GRANTED_POOL}:\n    members:\n      - {{ model: {GRANTED_MODEL} }}\n  \
             {WITHHELD_POOL}:\n    members:\n      - {{ model: {WITHHELD_MODEL} }}\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             rate_card:\n{}{}  fees: {{ per_request: 0 }}\n",
            rate_entry(GRANTED_MODEL),
            rate_entry(WITHHELD_MODEL)
        ))
        .boot();
    // Key access is deny by default: a mint that names no grant reaches nothing, so the open key
    // is granted every pool (`["*"]`).
    let open = node.mint(&json!({ "name": "catalog-open", "allowed_pools": ["*"] }));
    let scoped = node.mint(&json!({ "name": "catalog-scoped", "allowed_pools": [GRANTED_POOL] }));
    (node, open, scoped)
}

/// One catalog GET carrying this bearer.
fn list(node: &Node, path: &str, token: &str) -> Reply {
    let authorization = bearer(token);
    send(
        node.data,
        "GET",
        path,
        &[("Authorization", authorization.as_str())],
        &[],
    )
}

/// A catalog answer that is a 200 JSON listing.
fn listing(node: &Node, path: &str, token: &str) -> Reply {
    let reply = list(node, path, token);
    assert_eq!(
        reply.status,
        200,
        "GET {path} lists the caller's catalog: {}",
        reply.text()
    );
    assert!(
        reply
            .header("content-type")
            .is_some_and(|value| value.starts_with("application/json")),
        "GET {path} answers JSON: {:?}",
        reply.headers
    );
    reply.json();
    reply
}

/// The `id`s of an OpenAI `GET /v1/models` listing.
fn openai_ids(reply: &Reply) -> Vec<String> {
    let body = reply.json();
    body["data"]
        .as_array()
        .unwrap_or_else(|| panic!("an OpenAI listing has `data`: {body}"))
        .iter()
        .map(|entry| {
            entry["id"]
                .as_str()
                .unwrap_or_else(|| panic!("every listed model has an `id`: {body}"))
                .to_owned()
        })
        .collect()
}

fn chat(model: &str) -> Vec<u8> {
    json!({ "model": model, "messages": [{ "role": "user", "content": "hi" }] })
        .to_string()
        .into_bytes()
}

/// The proofs, named under the target so a run filtered by `e2e_catalog_scope` selects them.
mod e2e_catalog_scope {
    use super::*;

    #[test]
    fn an_open_key_sees_every_pool_and_model_so_the_withheld_names_exist() {
        let upstream = Scripted::start(200, &chat_answer(1, 1));
        let (node, open, _) = scoped_node("catalog-open", &upstream);

        let ids = openai_ids(&listing(&node, "/v1/models", &open.token));
        for name in [GRANTED_POOL, GRANTED_MODEL, WITHHELD_POOL, WITHHELD_MODEL] {
            assert!(
                ids.iter().any(|id| id == name),
                "an open key's /v1/models lists `{name}`: {ids:?}"
            );
        }
        let beta = listing(&node, "/v1beta/models", &open.token).text();
        for name in [GRANTED_POOL, WITHHELD_POOL] {
            assert!(
                beta.contains(name),
                "an open key's /v1beta/models lists `{name}`: {beta}"
            );
        }
        for name in [GRANTED_POOL, WITHHELD_POOL, WITHHELD_MODEL] {
            let one = list(&node, &format!("/v1/models/{name}"), &open.token);
            assert_eq!(
                one.status,
                200,
                "an open key's /v1/models/{name} finds it: {}",
                one.text()
            );
        }
    }

    #[test]
    fn a_scoped_key_never_sees_a_pool_or_model_outside_its_grant_on_any_catalog_route() {
        let upstream = Scripted::start(200, &chat_answer(1, 1));
        let (node, _, scoped) = scoped_node("catalog-scoped", &upstream);

        let models = listing(&node, "/v1/models", &scoped.token);
        let ids = openai_ids(&models);
        assert!(
            ids.iter().any(|id| id == GRANTED_POOL),
            "the scoped key's /v1/models lists its granted pool: {ids:?}"
        );
        assert!(
            !models.text().contains(WITHHELD),
            "the scoped key's /v1/models names nothing outside its grant: {}",
            models.text()
        );

        let beta = listing(&node, "/v1beta/models", &scoped.token);
        assert!(
            beta.text().contains(GRANTED_POOL),
            "the scoped key's /v1beta/models lists its granted pool: {}",
            beta.text()
        );
        assert!(
            !beta.text().contains(WITHHELD),
            "the scoped key's /v1beta/models names nothing outside its grant: {}",
            beta.text()
        );

        let granted = list(&node, &format!("/v1/models/{GRANTED_POOL}"), &scoped.token);
        assert_eq!(
            granted.status,
            200,
            "the scoped key's /v1/models/{GRANTED_POOL} finds its granted pool: {}",
            granted.text()
        );
        assert!(
            granted.text().contains(GRANTED_POOL),
            "the single-model answer names the granted pool: {}",
            granted.text()
        );
        for name in [WITHHELD_POOL, WITHHELD_MODEL] {
            let one = list(&node, &format!("/v1/models/{name}"), &scoped.token);
            assert_eq!(
                one.status,
                404,
                "the scoped key's /v1/models/{name} does not exist for it: {}",
                one.text()
            );
            assert!(
                !one.text().contains(WITHHELD),
                "the not-found answer does not echo the withheld name: {}",
                one.text()
            );
        }
    }

    /// D316-3: `GET /v1/models/<model>` answers the OpenAI model object for a name in the caller's
    /// visible catalog, and `404 model_not_found` (an `invalid_request_error`) for any other name.
    #[test]
    fn a_visible_name_retrieves_its_openai_model_object_and_any_other_is_404_model_not_found() {
        let upstream = Scripted::start(200, &chat_answer(1, 1));
        let (node, _, scoped) = scoped_node("catalog-retrieve", &upstream);

        let found = list(&node, &format!("/v1/models/{GRANTED_POOL}"), &scoped.token);
        assert_eq!(found.status, 200, "{}", found.text());
        let object = found.json();
        assert_eq!(
            object["object"].as_str(),
            Some("model"),
            "the answer is an OpenAI model object: {object}"
        );
        assert_eq!(
            object["id"].as_str(),
            Some(GRANTED_POOL),
            "the model object names the retrieved model: {object}"
        );

        for name in [WITHHELD_POOL, "no-such-model"] {
            let missing = list(&node, &format!("/v1/models/{name}"), &scoped.token);
            assert_eq!(missing.status, 404, "/v1/models/{name}: {}", missing.text());
            let body = missing.json();
            assert_eq!(
                body["error"]["code"].as_str(),
                Some("model_not_found"),
                "/v1/models/{name}: {body}"
            );
            assert_eq!(
                body["error"]["type"].as_str(),
                Some("invalid_request_error"),
                "/v1/models/{name}: {body}"
            );
        }
    }

    #[test]
    fn every_name_a_scoped_key_is_shown_it_can_call_and_every_withheld_name_is_refused_undialled() {
        let upstream = Scripted::start(200, &chat_answer(1, 1));
        let (node, _, scoped) = scoped_node("catalog-callable", &upstream);

        let shown = openai_ids(&listing(&node, "/v1/models", &scoped.token));
        assert!(!shown.is_empty(), "the scoped key is shown its grant");
        for name in &shown {
            let reply = post_json(
                node.data,
                "/v1/chat/completions",
                &scoped.token,
                &chat(name),
            );
            assert_eq!(
                reply.status,
                200,
                "`{name}`, listed for the scoped key, is one it can call: {}",
                reply.text()
            );
        }
        let served = upstream.posts("chat/completions");
        assert_eq!(
            served,
            shown.len(),
            "every listed name was served by the far end once"
        );

        for name in [WITHHELD_POOL, WITHHELD_MODEL] {
            let reply = post_json(
                node.data,
                "/v1/chat/completions",
                &scoped.token,
                &chat(name),
            );
            assert!(
                !reply.admitted(),
                "`{name}`, withheld from the scoped key, is refused at admission: {} {}",
                reply.status,
                reply.text()
            );
            let refused: Value = reply.json();
            assert!(
                refused.get("error").is_some(),
                "the refusal is an error answer: {refused}"
            );
        }
        assert_eq!(
            upstream.posts("chat/completions"),
            served,
            "no withheld name reached the far end"
        );
    }

    /// A key that holds no grant of the listing's kind is refused 403 at Approve on every catalog
    /// route and shown no name (KEY ACCESS = DENY BY DEFAULT: one judgement, the listing's walk
    /// kind judged before the plane renders, as on every kinded route).
    fn refused_every_catalog_route(node: &Node, token: &str, who: &str) {
        let paths = [
            "/v1/models".to_owned(),
            "/v1beta/models".to_owned(),
            format!("/v1/models/{GRANTED_POOL}"),
            format!("/v1/models/{WITHHELD_POOL}"),
            format!("/v1/models/{WITHHELD_MODEL}"),
        ];
        for path in &paths {
            let reply = list(node, path, token);
            assert_eq!(
                reply.status,
                403,
                "{who} is refused GET {path} for want of the grant: {}",
                reply.text()
            );
            for name in [GRANTED_POOL, GRANTED_MODEL, WITHHELD_POOL, WITHHELD_MODEL] {
                assert!(
                    !reply.text().contains(name),
                    "{who} is shown no `{name}` on {path}: {}",
                    reply.text()
                );
            }
        }
    }

    #[test]
    fn a_key_minted_with_no_grant_is_refused_403_on_every_catalog_route() {
        let upstream = Scripted::start(200, &chat_answer(1, 1));
        let (node, _, _) = scoped_node("catalog-ungranted", &upstream);
        let ungranted = node.mint(&json!({ "name": "catalog-ungranted" }));

        refused_every_catalog_route(&node, &ungranted.token, "a key with no grant");
        assert_eq!(
            upstream.posts("chat/completions"),
            0,
            "listing dials no far end"
        );
    }

    /// The card's case (AUTHZ-CATALOG-403): an engine-minted key granted every item of other
    /// kinds and no pool is refused 403 on the pool listing, never served a 200 empty list.
    #[test]
    fn a_key_granted_only_other_kinds_is_refused_403_on_every_catalog_route() {
        let upstream = Scripted::start(200, &chat_answer(1, 1));
        let (node, _, _) = scoped_node("catalog-other-kinds", &upstream);
        // Every other plane's grant, the root terms read from the running node (`/kinds`), so the
        // test names no term of its own beside the pool plane's.
        let kinds = node.operator("GET", "/api/v1/admin/kinds?category=plane", None);
        assert_eq!(kinds.status, 200, "the kinds: {}", kinds.text());
        let page = kinds.json();
        let others: Vec<String> = page["items"]
            .as_array()
            .map(|rows| {
                rows.iter()
                    .filter_map(|row| row["root_term"].as_str().map(str::to_owned))
                    .filter(|term| term != "pools")
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            !others.is_empty(),
            "a linked plane other than the pool plane declares a root term: {}",
            kinds.text()
        );
        let grants: String = others
            .iter()
            .map(|term| format!(r#","allowed_{term}":["*"]"#))
            .collect();
        let spec = format!(r#"{{"name":"catalog-other-kinds"{grants}}}"#);
        let spec = busbar_contract::json::parse_value(spec.as_bytes()).expect("the mint is JSON");
        let other = node.mint(&spec);

        refused_every_catalog_route(&node, &other.token, "a key granted only other kinds");
        assert_eq!(
            upstream.posts("chat/completions"),
            0,
            "listing dials no far end"
        );
    }

    #[test]
    fn a_catalog_route_answers_an_unverified_caller_only_the_one_unverified_answer() {
        let upstream = Scripted::start(200, &chat_answer(1, 1));
        let (node, _, _) = scoped_node("catalog-unverified", &upstream);

        for path in [
            "/v1/models",
            "/v1beta/models",
            "/v1/models/granted-pool",
            "/v1/models/withheld-pool",
        ] {
            let none = send(node.data, "GET", path, &[], &[]);
            assert!(
                none.is_the_unverified_answer(),
                "GET {path} without a credential: {} {}",
                none.status,
                none.text()
            );
            let forged = list(&node, path, "bb_not-a-key-anyone-issued");
            assert!(
                forged.is_the_unverified_answer(),
                "GET {path} with a key nobody issued: {} {}",
                forged.status,
                forged.text()
            );
        }
    }
}
