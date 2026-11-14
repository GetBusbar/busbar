// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin API held to its own document: who may do what, what survives a reload, and the shape of each answer.

use std::sync::Arc;

use busbar_engine::authn::{now_s, Mint};
use busbar_engine::store::CoreStore;
use busbar_engine::tokens::Signer;
use busbar_engine::{Chain, Keys, Link, Node, Outcome, Principal};
use busbar_host::carriers::Request;
use busbar_plugin_sdk::json::{self, Value};
use busbar_plugin_sdk::records::{tag as g, Reply, Writer as _};

use crate::tests::{test_call, WriteConfig};
use crate::{Admin, Live, Who};

fn rt() -> &'static tokio::runtime::Runtime {
    thread_local! {
        static RT: &'static tokio::runtime::Runtime =
            Box::leak(Box::new(busbar_host::rt::current_thread().expect("rt")));
    }
    RT.with(|rt| *rt)
}

fn signer() -> Signer {
    Signer::of_secret(&[7; 32]).expect("a signer")
}

/// An admin side of `source` over `store`, publishing changed configurations.
pub(super) fn admin_of(source: &str, store: Option<&Arc<CoreStore>>) -> Admin {
    let settled = busbar_config::load::read(source).expect("settled");
    let mut node = Node::default().signing(signer());
    if let Some(store) = store {
        node = node.storing(Some(Arc::clone(store)));
    }
    node.remint(settled.minting());
    Admin::new(
        Arc::new(node),
        Chain(vec![Link::Keys]),
        &settled,
        "1.6.0",
        false,
    )
    .rebuilding(|_| Ok((Vec::new(), Chain(Vec::new()), Chain(vec![Link::Keys]))))
}

fn plain() -> Admin {
    admin_of(
        "config_version: 1\nproviders: {}\nauth: {chain: [anonymous]}\n",
        None,
    )
}

/// Mints an admin key of `scope`, held to `verbs` when they are given: its id and token.
pub(super) fn admin_key(admin: &Admin, scope: &str, verbs: Option<&[&str]>) -> (String, String) {
    let asked = Mint {
        name: "k".into(),
        admin: Some(scope.into()),
        admin_verbs: verbs.map(|v| v.iter().map(|s| (*s).to_owned()).collect()),
        ..Mint::default()
    };
    let (key, token) = admin.node.keys().mint(asked).expect("mints");
    (key.id, token)
}

pub(super) fn call(
    admin: &Admin,
    token: &str,
    method: &str,
    route: &str,
    body: &str,
) -> (u32, String) {
    let path = format!("/api/v1/admin{route}");
    test_call(admin, rt(), token, method, &path, body.as_bytes())
}

pub(super) fn parsed(body: &str) -> Value {
    json::parse_value(body.as_bytes()).unwrap_or_else(|e| panic!("JSON ({e}): {body}"))
}

fn reason(body: &str) -> String {
    let doc = parsed(body);
    doc["error"]["reason"].as_str().unwrap_or("").to_owned()
}

/// A request to `route` carrying `token` and the header fields `pairs`.
fn request(token: &str, method: &str, route: &str, pairs: &[(&str, &str)], body: &str) -> Request {
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, method).expect("method");
    head.put_text(g::H_PATH, &format!("/api/v1/admin{route}"))
        .expect("path");
    let bearer = format!("Bearer {token}");
    head.put_pair(g::PAIR, "Authorization", bearer.as_bytes())
        .expect("credential");
    for (name, value) in pairs {
        head.put_pair(g::PAIR, name, value.as_bytes())
            .expect("field");
    }
    Request {
        head: head.as_bytes().to_vec(),
        body: body.as_bytes().to_vec(),
        ..Request::default()
    }
}

/// Serves `request`: its status and body.
fn serve(admin: &Admin, request: &Request) -> (u32, String) {
    use busbar_host::carriers::Exchange as _;
    let mut out = crate::tests::TestCapture::default();
    rt().block_on(admin.serve(request, &mut out));
    (out.status, String::from_utf8_lossy(&out.body).into_owned())
}

#[test]
fn a_dry_run_never_answers_with_the_nodes_environment() {
    let admin = plain();
    let (_, token) = admin_key(&admin, "read-only", None);
    let secret = std::env::var("PATH").expect("PATH is set");
    let body = r#"{"config":{"config_version":1,"public_url":"${PATH}"},"providers":{}}"#;
    let (status, answer) = call(&admin, &token, "POST", "/config/validate", body);
    assert_eq!(status, 200, "{answer}");
    assert!(!answer.contains(&secret), "{answer}");
}

#[test]
fn a_restricted_key_neither_rotates_nor_patches_a_broader_admin_key() {
    let admin = plain();
    let (broad, _) = admin_key(&admin, "full", None);
    let verbs = ["get_keys", "post_keys_id_rotate", "patch_keys_id"];
    let (own, token) = admin_key(&admin, "full", Some(&verbs));
    let rotate = |id: &str| call(&admin, &token, "POST", &format!("/keys/{id}/rotate"), "");
    let (status, answer) = rotate(&broad);
    assert_eq!(status, 403, "{answer}");
    assert!(!answer.contains("bbk_"), "no token is handed out: {answer}");
    let (status, answer) = call(
        &admin,
        &token,
        "PATCH",
        &format!("/keys/{broad}"),
        r#"{"enabled":false}"#,
    );
    assert_eq!(status, 403, "{answer}");
    let kept = admin.node.keys().get(&broad).expect("the key stands");
    assert_eq!((kept.enabled, kept.rotation_count), (true, 0));
    assert_eq!(rotate(&own).0, 200, "its own grant is no broader");
}

#[test]
fn a_restricted_key_cannot_move_a_provider_to_another_host() {
    let (store, _held) = crate::issuer::shared_tests::fixture::store("contract-catalog");
    let config = WriteConfig::new("");
    let admin = admin_of(&config.source, Some(&store));
    let patch = r#"{"providers_patch":{"set":{"/acme":{"protocol":"openai","base_url":"https://other.example/v1"}}}}"#;
    let (_, token) = admin_key(&admin, "full", Some(&["put_config_settings"]));
    let (status, answer) = call(&admin, &token, "PUT", "/config/settings", patch);
    assert_eq!(status, 403, "{answer}");
    let (_, full) = admin_key(&admin, "full", None);
    let (status, answer) = call(&admin, &full, "PUT", "/config/settings", patch);
    assert_eq!(status, 200, "{answer}");
}

#[test]
fn a_role_holds_the_verbs_its_binding_names() {
    let source = "config_version: 1\nidentity-providers:\n  corp: {module: oidc, max_admin_scope: full}\n  \
                  low: {module: oidc}\nauth:\n  chain: [anonymous]\n  role_bindings:\n    corp:\n      \
                  auditor: {verbs: [get_audit]}\n      minter: {verbs: [post_keys]}\n      boss: {verbs: \"*\"}\n    \
                  low:\n      minter: {verbs: [post_keys]}\n";
    let settled = busbar_config::load::read(source).expect("settled");
    let live = Live::from_settled(&settled, 0, 0);
    let who = |provider: &str, roles: &[&str]| {
        let outcome = Outcome::Verified(Principal::Identity {
            provider: provider.into(),
            subject: "alice".into(),
            operator: false,
            roles: roles.iter().map(|r| (*r).to_owned()).collect(),
            replay: None,
            facts: Default::default(),
        });
        Who::of(outcome, &Keys::default(), &live)
    };
    let auditor = who("corp", &["auditor"]).expect("a named verb admits");
    assert!(auditor.permits("GET", "/audit") && !auditor.permits("GET", "/keys"));
    let both = who("corp", &["auditor", "minter"]).expect("the union");
    assert!(both.permits("GET", "/audit") && both.permits("POST", "/keys"));
    assert!(!both.permits("DELETE", "/keys/vk_1"));
    let boss = who("corp", &["boss"]).expect("every verb");
    assert!(boss.permits("POST", "/config/apply") && boss.verbs.is_none());
    assert!(
        who("low", &["minter"]).is_none(),
        "the provider's ceiling caps a named verb"
    );
}

#[test]
fn a_mint_is_held_to_the_ceilings_of_the_minters_roles() {
    let source = "config_version: 1\nproviders: {}\nauth:\n  chain: [anonymous]\n  policy:\n    \
                  mint_ceilings:\n      dev: {allowed_pools: [cheap], max_ttl: 1h}\n";
    let mut admin = admin_of(source, None);
    admin.grants = vec!["allowed_pools".to_owned()];
    let who = Who {
        principal: "corp:alice".into(),
        kind: "identity_provider",
        id: "corp".into(),
        scope: "full".into(),
        verbs: None,
        roles: vec!["dev".into()],
    };
    let mint = |body: &str| {
        let asked = request("", "POST", "/keys", &[], body);
        rt().block_on(admin.route_async(&who, "POST", "/keys", &asked))
            .status
    };
    assert_eq!(mint(r#"{"name":"a","allowed_pools":["*"]}"#), 403);
    assert_eq!(
        mint(r#"{"name":"b","allowed_pools":["cheap"],"expires_in":"2h"}"#),
        403
    );
    assert_eq!(mint(r#"{"name":"c","allowed_pools":["cheap"]}"#), 201);
}

#[test]
fn a_base_hook_added_to_the_file_runs_after_a_reload_beside_an_api_hook() {
    let (store, _held) = crate::issuer::shared_tests::fixture::store("contract-hooks");
    let base = "hooks:\n  a: {module: m}\n";
    let config = WriteConfig::new(base);
    let path = std::env::temp_dir().join(format!("contract-hooks-{}.yaml", std::process::id()));
    std::fs::write(&path, &config.source).expect("write config");
    let admin = admin_of(&config.source, Some(&store)).reloading(path.clone(), None);
    let (_, token) = admin_key(&admin, "full", None);
    let hook = r#"{"name":"x","config":{"module":"m"}}"#;
    let (status, answer) = call(&admin, &token, "POST", "/hooks", hook);
    assert_eq!(status, 201, "{answer}");
    let with_guard = config
        .source
        .replace(base, "hooks:\n  a: {module: m}\n  guard: {module: m}\n");
    std::fs::write(&path, with_guard).expect("edit config");
    let (status, answer) = call(&admin, &token, "POST", "/config/reload", "");
    let _ = std::fs::remove_file(&path);
    assert_eq!(status, 200, "{answer}");
    let (_, listed) = call(&admin, &token, "GET", "/hooks", "");
    for name in ["a", "guard", "x"] {
        assert!(
            listed.contains(&format!(r#""name":"{name}""#)),
            "{name}: {listed}"
        );
    }
}

#[test]
fn group_writes_go_on_after_an_apply_that_changes_the_base_groups() {
    let (store, _held) = crate::issuer::shared_tests::fixture::store("contract-groups");
    let config = WriteConfig::new("groups:\n  team-a: {}\n");
    let admin = admin_of(&config.source, Some(&store));
    let (_, token) = admin_key(&admin, "full", None);
    let (status, answer) = call(
        &admin,
        &token,
        "PUT",
        "/config/settings",
        r#"{"limits":{"request_body_read_timeout_secs":20}}"#,
    );
    assert_eq!(status, 200, "{answer}");
    let doc = busbar_plugin_sdk::yaml::from_str::<busbar_plugin_sdk::yaml::Value>(
        &config
            .source
            .replace("team-a: {}", "team-a: {}\n  team-b: {}"),
    )
    .expect("a document");
    let applied = format!(r#"{{"config":{}}}"#, crate::control::to_json(&doc));
    let (status, answer) = call(&admin, &token, "POST", "/config/apply", &applied);
    assert_eq!(status, 200, "{answer}");
    let group = r#"{"name":"leaf","config":{"parent":"team-a"}}"#;
    let (status, answer) = call(&admin, &token, "POST", "/groups", group);
    assert_eq!(status, 201, "{answer}");
}

#[test]
fn a_hook_is_attached_to_a_member_set_whose_name_holds_a_dot() {
    let config =
        WriteConfig::new("hooks:\n  h: {module: m}\npools:\n  gpt-4.1:\n    members: []\n");
    // The hook is the document's own here, so it is written through the API document only.
    let admin = admin_of(&config.source, None);
    *crate::wlock(&admin.boot_source) = String::from("config_version: 1\n");
    let (_, token) = admin_key(&admin, "full", None);
    let route = "/hooks/h/attachments/pools.gpt-4.1";
    let (status, answer) = call(&admin, &token, "PUT", route, r#"{"position":"last"}"#);
    assert_eq!(status, 200, "{answer}");
    let attached = &parsed(&answer)["attachments"][0];
    assert_eq!(attached["target"].as_str(), Some("pools.gpt-4.1"));
    assert_eq!(attached["position"].as_u64(), Some(0), "{answer}");
    let (status, answer) = call(&admin, &token, "DELETE", route, "");
    assert_eq!(status, 200, "{answer}");
}

#[test]
fn a_path_segment_is_percent_decoded_once() {
    let admin = plain();
    let (_, token) = admin_key(&admin, "full", None);
    let created = r#"{"name":"user:a b@example.com","config":{}}"#;
    assert_eq!(call(&admin, &token, "POST", "/groups", created).0, 201);
    let route = "/groups/user%3Aa%20b%40example.com";
    assert_eq!(call(&admin, &token, "GET", route, "").0, 200);
    assert_eq!(
        call(&admin, &token, "PATCH", route, r#"{"enabled":false}"#).0,
        200
    );
    for bad in [
        "/groups/a%2",
        "/groups/a%zz",
        "/groups/%ff",
        "/keys/a%2Frevoke",
    ] {
        assert_eq!(call(&admin, &token, "GET", bad, "").0, 400, "{bad}");
    }
}

#[test]
fn the_anti_sprawl_caps_hold_on_mint_and_rebind() {
    let source = "config_version: 1\nproviders: {}\nauth: {chain: [anonymous]}\n\
                  limits: {max_keys_per_principal: 1, max_auto_provisioned_groups: 1}\n\
                  groups:\n  team: {}\n  other: {}\n";
    let admin = admin_of(source, None);
    let (_, token) = admin_key(&admin, "full", None);
    let mint = |body: &str| call(&admin, &token, "POST", "/keys", body);
    assert_eq!(mint(r#"{"name":"a","group":"team"}"#).0, 201);
    let (status, answer) = mint(r#"{"name":"b","group":"team"}"#);
    assert_eq!((status, reason(&answer).as_str()), (409, "at_key_cap"));
    let (status, moved) = mint(r#"{"name":"c","group":"other"}"#);
    assert_eq!(status, 201, "{moved}");
    let id = parsed(&moved)["id"].as_str().expect("id").to_owned();
    let rebind = r#"{"group":"team"}"#;
    assert_eq!(
        call(&admin, &token, "PATCH", &format!("/keys/{id}"), rebind).0,
        409
    );
    assert_eq!(
        mint(r#"{"name":"d","group":"leaf-1","parent":"team"}"#).0,
        201
    );
    assert_eq!(
        mint(r#"{"name":"e","group":"leaf-2","parent":"team"}"#).0,
        409
    );
}

#[test]
fn a_key_minted_disabled_takes_no_place_until_it_is_enabled() {
    let source = "config_version: 1\nproviders: {}\nauth: {chain: [anonymous]}\n\
                  limits: {max_keys_per_principal: 1}\ngroups:\n  team: {}\n";
    let admin = admin_of(source, None);
    let (_, token) = admin_key(&admin, "full", None);
    let mint = |body: &str| call(&admin, &token, "POST", "/keys", body);
    assert_eq!(mint(r#"{"name":"live","group":"team"}"#).0, 201);
    let (status, spare) = mint(r#"{"name":"spare","group":"team","enabled":false}"#);
    assert_eq!(status, 201, "{spare}");
    let id = parsed(&spare)["id"].as_str().expect("id").to_owned();
    let (route, enable) = (format!("/keys/{id}"), r#"{"enabled":true}"#);
    let (status, refused) = call(&admin, &token, "PATCH", &route, enable);
    assert_eq!((status, reason(&refused).as_str()), (409, "at_key_cap"));
}

#[test]
fn a_base_group_the_tree_cannot_read_is_refused_not_dropped() {
    let source = "config_version: 1\nproviders: {}\nauth: {chain: [anonymous]}\n\
                  groups:\n  team:\n    child_defaults: {limits: []}\n";
    let settled = busbar_config::load::read(source).expect("settled");
    let node = Arc::new(Node::default().signing(signer()));
    let chain = Chain(vec![Link::Keys]);
    let refused = Admin::try_new(node, chain, &settled, "1.6.0", false).map(|_| ());
    let why = refused.expect_err("a misspelt field is refused");
    assert!(
        why.contains("groups.team") && why.contains("child_defaults"),
        "{why}"
    );
}

#[test]
fn a_rotated_key_answers_when_its_new_token_expires() {
    let admin = plain();
    let (_, token) = admin_key(&admin, "full", None);
    let year = r#"{"name":"y","expires_in":"365d"}"#;
    let (_, minted) = call(&admin, &token, "POST", "/keys", year);
    let id = parsed(&minted)["id"].as_str().expect("id").to_owned();
    let (status, rotated) = call(&admin, &token, "POST", &format!("/keys/{id}/rotate"), "");
    assert_eq!(status, 200, "{rotated}");
    let expires = parsed(&rotated)["expires_at"].as_u64().expect("an expiry");
    assert!(expires <= now_s() + 90 * 86_400, "{rotated}");
}

#[test]
fn whoami_states_when_a_key_expires() {
    let admin = plain();
    let (_, token) = admin_key(&admin, "read-only", None);
    let (_, view) = call(&admin, &token, "GET", "/whoami", "");
    let expires = parsed(&view)["credential"]["expires_at"].as_u64();
    assert!(expires.is_some_and(|at| at > now_s()), "{view}");
}

#[test]
fn a_retried_key_delete_replays_its_answer() {
    let (store, _held) = crate::issuer::shared_tests::fixture::store("contract-idemp");
    let admin = admin_of(
        "config_version: 1\nproviders: {}\nauth: {chain: [anonymous]}\n",
        Some(&store),
    );
    let (_, token) = admin_key(&admin, "full", None);
    let (id, _) = admin_key(&admin, "read-only", None);
    let send = |key: &str| {
        let route = format!("/keys/{id}");
        let pairs = [("Idempotency-Key", key)];
        serve(&admin, &request(&token, "DELETE", &route, &pairs, "")).0
    };
    assert_eq!(send("bad key"), 400, "a malformed key is refused");
    assert_eq!(send("del-1"), 204);
    assert_eq!(send("del-1"), 204, "the retry replays the first answer");
}

#[test]
fn a_refusal_states_its_contract_reason_and_details() {
    let admin = plain();
    let (_, full) = admin_key(&admin, "full", None);
    let (_, reads) = admin_key(&admin, "read-only", None);
    let (status, body) = call(&admin, &reads, "POST", "/keys", r#"{"name":"x"}"#);
    let doc = parsed(&body);
    assert_eq!(status, 403, "{body}");
    assert_eq!(reason(&body), "insufficient_scope");
    let details = &doc["error"]["details"];
    assert_eq!(details["required_scope"].as_str(), Some("full"), "{body}");
    assert_eq!(details["required_verb"].as_str(), Some("post_keys"));
    let (status, body) = call(&admin, &full, "DELETE", "/info", "");
    assert_eq!(
        (status, reason(&body).as_str()),
        (405, "method_not_allowed")
    );
    let (status, body) = call(&admin, &full, "POST", "/plugins/reload", "{}");
    assert_eq!(status, 501);
    let why = parsed(&body)["error"]["message"]
        .as_str()
        .map(str::to_owned);
    assert!(why.is_some_and(|m| m.contains("restart")), "{body}");
}

#[test]
fn a_body_over_the_limit_is_answered_in_the_admin_envelope() {
    let admin = plain();
    let (_, token) = admin_key(&admin, "full", None);
    let mut over = request(&token, "POST", "/keys", &[], "");
    over.over = true;
    let (status, body) = serve(&admin, &over);
    assert_eq!((status, reason(&body).as_str()), (413, "request_too_large"));
    let id = parsed(&body)["error"]["request_id"].as_str().map(str::len);
    assert!(id.is_some_and(|n| n > 0), "{body}");
}

#[test]
fn a_mint_the_contract_refuses_mints_nothing() {
    let admin = plain();
    let (_, token) = admin_key(&admin, "full", None);
    let before = admin.node.keys().list().len();
    let long = "l".repeat(65);
    for body in [
        r#"{"admin":{"scope":"read-only"}}"#.to_owned(),
        r#"{"name":"k","audience":""}"#.to_owned(),
        r#"{"name":"k","admin":{"scope":"full","verbs":["get_nothing"]}}"#.to_owned(),
        r#"{"name":"k","allow_caller_credential":["no-such-set"]}"#.to_owned(),
        format!(r#"{{"name":"k","labels":{{"{long}":"v"}}}}"#),
        format!(r#"{{"name":"{}"}}"#, "n".repeat(257)),
    ] {
        let (status, answer) = call(&admin, &token, "POST", "/keys", &body);
        assert_eq!(status, 400, "{body}: {answer}");
    }
    assert_eq!(admin.node.keys().list().len(), before);
}

#[test]
fn a_group_patch_refuses_a_misspelt_field_set_to_null() {
    let admin = plain();
    let (_, token) = admin_key(&admin, "full", None);
    call(
        &admin,
        &token,
        "POST",
        "/groups",
        r#"{"name":"t","config":{}}"#,
    );
    let (status, body) = call(&admin, &token, "PATCH", "/groups/t", r#"{"parnet":null}"#);
    assert_eq!(status, 400, "{body}");
}

#[test]
fn each_write_is_audited_under_its_documented_action_with_its_request_id() {
    let admin = plain();
    let (_, token) = admin_key(&admin, "full", None);
    call(
        &admin,
        &token,
        "POST",
        "/groups",
        r#"{"name":"t","config":{}}"#,
    );
    call(&admin, &token, "PATCH", "/groups/t", r#"{"enabled":false}"#);
    call(&admin, &token, "PUT", "/groups/t", r#"{"config":{}}"#);
    let (status, _) = call(&admin, &token, "POST", "/restart", r#"{"confirm":"yes"}"#);
    assert_eq!(status, 400);
    let rows = |action: &str| {
        let page = admin.node.ledger().audit(&format!("action={action}"));
        parsed(&page.expect("audit"))
    };
    for (action, outcome) in [
        ("group.patch", "applied"),
        ("group.replace", "applied"),
        ("admin.restart", "rejected"),
    ] {
        let page = rows(action);
        let row = &page["items"][0];
        assert_eq!(row["outcome"].as_str(), Some(outcome), "{action}: {page}");
        let id = row["request_id"].as_str().unwrap_or("");
        assert!(id.starts_with("r_"), "{action}: {page}");
    }
}

#[test]
fn a_reload_needs_no_if_match_and_a_restart_takes_the_bare_version() {
    let config = WriteConfig::new("");
    let source = config
        .source
        .replace("auth:\n", "auth:\n  require_if_match: true\n");
    let path = std::env::temp_dir().join(format!("contract-reload-{}.yaml", std::process::id()));
    std::fs::write(&path, &source).expect("write config");
    let admin = admin_of(&source, None).reloading(path.clone(), None);
    let (_, token) = admin_key(&admin, "full", None);
    let (status, body) = call(&admin, &token, "POST", "/config/reload", "");
    let _ = std::fs::remove_file(&path);
    assert_eq!(status, 200, "{body}");
    let version = format!("\"{}\"", admin.live().version);
    let tagged = [("If-Match", version.as_str())];
    let asked = request(&token, "POST", "/restart", &tagged, r#"{"confirm":3}"#);
    let (status, body) = serve(&admin, &asked);
    assert_eq!((status, reason(&body).as_str()), (400, "malformed_body"));
}

#[test]
fn a_metrics_scrape_honours_q_zero_and_head() {
    let refused = crate::negotiate_metrics(Some("application/json;q=0"));
    assert!(matches!(refused, crate::MetricsRepr::PlainText));
    let admin = plain();
    let (_, token) = admin_key(&admin, "read-only", None);
    let (status, _) = test_call(&admin, rt(), &token, "HEAD", "/metrics", b"");
    assert_eq!(status, 200);
}

#[test]
fn a_version_states_the_hooks_that_were_global_in_it() {
    let versions = crate::versions::Versions::default();
    let hook = busbar_plugin_sdk::yaml::Value::Map(Vec::new());
    versions.record_with(1, "op", "s", vec![("h".into(), hook)], vec!["h".into()]);
    let body = versions.one("1").body.into_owned();
    assert!(body.contains(r#""global":true"#), "{body}");
}

#[test]
fn a_cache_flush_answers_a_count() {
    let admin = plain();
    let (_, token) = admin_key(&admin, "full", None);
    let (status, body) = call(&admin, &token, "POST", "/auth/cache/flush", "{}");
    assert_eq!(status, 200, "{body}");
    assert!(parsed(&body)["flushed"].as_u64().is_some(), "{body}");
}

#[test]
fn an_undeclared_record_attribute_is_named_in_the_refusal() {
    let node = Node::default();
    let err = node.ledger().validate_records_stream_query("attr.nope=x");
    let answer = crate::usage::record_err_answer(err.expect_err("undeclared"));
    assert_eq!(answer.status, 400);
    assert_eq!(answer.body, r#"{"attribute":"nope"}"#);
}

#[test]
fn a_deleted_key_is_listed_only_when_tombstoned_keys_are_asked_for() {
    let (store, _held) = crate::issuer::shared_tests::fixture::store("contract-tombstones");
    let admin = admin_of(
        "config_version: 1\nproviders: {}\nauth: {chain: [anonymous]}\n",
        Some(&store),
    );
    let attached = admin.node.keys().attach_store(Arc::clone(&store));
    attached.expect("the key table attaches");
    let (full, token) = admin_key(&admin, "full", None);
    let (gone, _) = admin_key(&admin, "read-only", None);
    let get = |route: &str| {
        let (status, body) = call(&admin, &token, "GET", route, "");
        assert_eq!(status, 200, "{route}: {body}");
        parsed(&body)
    };
    // Every page of `query`, one key at a time.
    let listed = |query: &str| {
        let (mut rows, mut cursor) = (Vec::new(), String::new());
        for _ in 0..4 {
            let page = get(&format!("/keys?limit=1{query}{cursor}"));
            for row in page["items"].as_array().expect("items") {
                let text = |field: &str| row[field].as_str().unwrap_or("").to_owned();
                rows.push((text("id"), text("state")));
            }
            let Some(next) = page["next_cursor"].as_str() else {
                break;
            };
            cursor = format!("&cursor={next}");
        }
        rows
    };
    let (status, body) = call(&admin, &token, "DELETE", &format!("/keys/{gone}"), "");
    assert_eq!(status, 204, "{body}");
    let read = get(&format!("/keys/{gone}"));
    assert_eq!(read["state"].as_str(), Some("tombstoned"));

    let live = (full, "active".to_owned());
    assert_eq!(listed(""), std::slice::from_ref(&live));
    let mut both = vec![live, (gone, "tombstoned".to_owned())];
    both.sort();
    assert_eq!(listed("&include=tombstoned"), both);
}
