// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin answers against `dist/default/openapi.json` (OpenAPI 1.6.0): `WhoamiView.verbs`/`rate`, the
//! `Page_PluginView` list and its `?type=`, `RestartView` (`202`, `If-Match`), `ConfigSettingsView`, `HookView` on
//! hook writes, hook-read ETags, `HookStatusView`, `OverlayResetView.reset`, `allow_caller_credential` on a key,
//! `GET /operations/{key}`, `GET /config/tree`, `POST /commit-upgrade`, `POST /chain-break`, the hook attachment
//! routes and `POST /plugins/{kind}/{name}/reopen`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, RwLock};

use busbar_engine::{Chain, Link, Node};
use busbar_host::carriers::Request;
use busbar_plugin_sdk::json::{self, JsonContainerTrait as _, JsonValueTrait as _, Value};
use busbar_plugin_sdk::records::{tag as g, Reply, Writer as _};
use busbar_plugin_sdk::yaml;

use crate::{budget, groups::Groups, versions, Admin, Answer, Live, LoadedPlugin, Who};

const HOOKS: &str =
    "hooks:\n  h:\n    module: m\n    settings:\n      a: 1\npools:\n  hooks: [h]\n";

fn admin(source: &str) -> Admin {
    let chain = Arc::new(Chain(vec![Link::Keys]));
    let parsed = yaml::from_str::<yaml::Value>(source).unwrap_or(yaml::Value::Null);
    let (settings, hooks) = crate::control::overlay_caches(&parsed, &["security"]);
    let settings_json = crate::control::to_json(&settings);
    Admin {
        node: Arc::new(
            Node::default()
                .signing(busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("a signer")),
        ),
        chain: RwLock::new(Arc::clone(&chain)),
        admin_auth_lock: tokio::sync::Mutex::new(()),
        key_write_lock: std::sync::Mutex::new(()),
        publish_lock: std::sync::Mutex::new(()),
        boot_chain: RwLock::new(chain),
        boot_source: RwLock::new(String::new()),
        boot_providers: RwLock::new(String::new()),
        desired_source: RwLock::new(source.to_owned()),
        live_providers: RwLock::new(String::new()),
        verifiers: RwLock::new(Vec::new()),
        groups: Groups::default(),
        live: RwLock::new(Arc::new(Live {
            source: busbar_config::Source(source.to_owned()),
            configured: String::from(r#""planes":[]"#),
            root_settings_json: settings_json.into(),
            ..Live::default()
        })),
        config_version: AtomicU64::new(0),
        providers_path: RwLock::new(PathBuf::new()),
        overlay_remerged: AtomicBool::new(true),
        rebuild: None,
        validator: None,
        files: None,
        instances: vec![crate::Instance {
            kind: "store",
            id: "main".into(),
            plugin: "store-file".into(),
            version: "1".into(),
        }],
        planes: Vec::new(),
        release: "1.6.0",
        config_only: false,
        locked: false,
        hooks_store: RwLock::new(hooks),
        started_at_ms: 7,
        incarnation: None,
        node_id: Some("node_0000000000000001".into()),
        auth_modules: vec!["keys".into()],
        hook_plugins: Vec::new(),
        loaded_plugins: vec![
            LoadedPlugin {
                file: "hook-a.bbp".into(),
                name: "hook-a".into(),
                kind: "hook",
                version: "1.0.0".into(),
            },
            LoadedPlugin {
                file: "store-b.bbp".into(),
                name: "store-b".into(),
                kind: "store",
                version: "2.0.0".into(),
            },
        ],
        grants: vec!["allowed_pools".to_owned()],
        shapes: Vec::new(),
        versions: versions::Versions::default(),
        issuer: None,
        budget: budget::Budget::default(),
        next_id: AtomicU64::new(1),
        boot_reg: std::sync::Mutex::new((None, None)),
        doc_stages: RwLock::new(Vec::new()),
        prov_stages: RwLock::new(Vec::new()),
        typed_overrides: RwLock::new(yaml::Value::Map(Vec::new())),
        overlay_base_digest: RwLock::new(String::new()),
        persisted_overlay_raw: RwLock::new(None),
        exports: None,
        retired_header: None,
    }
}

fn who(principal: &str, scope: &str, verbs: Option<&[&str]>) -> Who {
    Who {
        principal: principal.into(),
        kind: "operator",
        id: "admin-tokens".into(),
        scope: scope.into(),
        verbs: verbs.map(|v| v.iter().map(|s| (*s).to_owned()).collect()),
        roles: Vec::new(),
    }
}

/// A request for `method` on `target` (below the admin mount), with `pairs` as headers.
fn request(method: &str, target: &str, pairs: &[(&str, &str)], body: &[u8]) -> Request {
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, method).expect("fits");
    head.put_text(g::H_PATH, &format!("/api/v1/admin{target}"))
        .expect("fits");
    for (name, value) in pairs {
        head.put_pair(g::PAIR, name, value.as_bytes())
            .expect("fits");
    }
    Request {
        head: head.as_bytes().to_vec(),
        body: body.to_vec(),
        ..Request::default()
    }
}

/// `method` on `target` as `who`: the config-write door first, then the route table, as the listener serves it.
fn call(
    admin: &Admin,
    who: &Who,
    method: &str,
    target: &str,
    pairs: &[(&str, &str)],
    body: &[u8],
) -> Answer {
    let owned_auth;
    let mut hdrs = pairs.to_vec();
    if !pairs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        && !who.scope.is_empty()
    {
        let (_, tok) = admin
            .node
            .keys()
            .mint(busbar_engine::authn::Mint {
                name: who.principal.clone(),
                admin: Some(who.scope.clone()),
                admin_verbs: who.verbs.clone(),
                ..Default::default()
            })
            .expect("mint parity key");
        owned_auth = format!("Bearer {tok}");
        hdrs.push(("Authorization", owned_auth.as_str()));
    }
    let req = request(method, target, &hdrs, body);
    let route = target.split_once('?').map_or(target, |(r, _)| r);
    busbar_host::rt::current_thread()
        .expect("test rt")
        .block_on(async {
            match Box::pin(admin.config_write(who, method, route, &req)).await {
                Some(answer) => answer,
                None => Box::pin(admin.route_async(who, method, route, &req)).await,
            }
        })
}

fn parsed(answer: &Answer) -> Value {
    json::parse_typed(answer.body.as_bytes())
        .unwrap_or_else(|e| panic!("a JSON body ({e}): {}", answer.body))
}

fn strs(view: &Value, field: &str) -> Vec<String> {
    view.get(field)
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("`{field}` is an array"))
        .iter()
        .map(|item| item.as_str().unwrap_or("<not a string>").to_owned())
        .collect()
}

fn has_all(view: &Value, fields: &[&str], body: &str) {
    for field in fields {
        assert!(view.get(field).is_some(), "`{field}` is required: {body}");
    }
}

#[test]
fn compact_openapi_serves_the_exact_document_and_keeps_verb_lookup() {
    use crate::openapi::OPENAPI_GZ;
    assert!(OPENAPI_GZ.len() < 192 * 1024, "{} bytes", OPENAPI_GZ.len());
    assert_eq!(&OPENAPI_GZ[..8], &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0]);
    let original = include_bytes!("../../../dist/default/openapi.json");
    let admin = admin("");
    let reader = who("op", "read-only", None);
    assert!(crate::OPENAPI_OPS
        .iter()
        .any(|op| op.verb == "get_openapi_json"));
    for method in ["GET", "HEAD"] {
        let answer = call(&admin, &reader, method, "/openapi.json", &[], b"");
        assert_eq!(answer.status, 200);
        assert!(
            answer.body.as_bytes() == original,
            "{method} changed the document"
        );
    }
}

#[test]
fn whoami_states_the_callers_sorted_verbs_and_its_rate() {
    let admin = admin("");
    let full = call(&admin, &who("op", "full", None), "GET", "/whoami", &[], b"");
    assert_eq!(full.status, 200, "{}", full.body);
    let view = parsed(&full);
    let verbs = strs(&view, "verbs");
    let mut sorted = verbs.clone();
    sorted.sort();
    assert_eq!(verbs, sorted, "sorted: {}", full.body);
    for verb in ["get_whoami", "post_keys", "post_restart"] {
        assert!(verbs.iter().any(|v| v == verb), "{verb}: {}", full.body);
    }
    for class in ["config", "crud", "plugin_inspect", "read"] {
        has_all(
            &view["rate"][class],
            &["limit", "window_s", "remaining"],
            &full.body,
        );
    }
    assert_eq!(view["rate"]["config"]["limit"].as_u64(), Some(10));
    assert_eq!(view["rate"]["crud"]["remaining"].as_u64(), Some(60));

    let ro = call(
        &admin,
        &who("ro", "read-only", None),
        "GET",
        "/whoami",
        &[],
        b"",
    );
    let ro_verbs = strs(&parsed(&ro), "verbs");
    assert!(ro_verbs.iter().any(|v| v == "get_whoami"), "{}", ro.body);
    assert!(!ro_verbs.iter().any(|v| v == "post_keys"), "{}", ro.body);

    let listed = who("k", "full", Some(&["post_keys", "get_keys"]));
    let only = call(&admin, &listed, "GET", "/whoami", &[], b"");
    let listed_view = parsed(&only);
    assert_eq!(listed_view["verbs_all"].as_bool(), Some(false));
    // Whoami lists every callable operation, including the three built-in discovery verbs.
    assert_eq!(
        strs(&listed_view, "verbs"),
        [
            "get_keys",
            "get_openapi_json",
            "get_operations_key",
            "get_whoami",
            "post_keys",
        ],
        "{}",
        only.body
    );
}

#[test]
fn the_plugin_list_is_a_plugin_view_page_filtered_by_type() {
    let admin = admin("");
    let op = who("op", "full", None);
    let missing = call(&admin, &op, "GET", "/plugins", &[], b"");
    assert_eq!(missing.status, 400, "{}", missing.body);

    let hooks = call(&admin, &op, "GET", "/plugins?type=hooks", &[], b"");
    assert_eq!(hooks.status, 200, "{}", hooks.body);
    let page = parsed(&hooks);
    assert!(page.get("next_cursor").is_some(), "{}", hooks.body);
    let items: Vec<&Value> = page["items"].as_array().expect("items").iter().collect();
    assert_eq!(items.len(), 1, "{}", hooks.body);
    has_all(
        items[0],
        &["name", "type", "loader", "active", "target", "has_schema"],
        &hooks.body,
    );
    assert_eq!(items[0]["type"].as_str(), Some("hook"));
    assert_eq!(items[0]["loader"].as_str(), Some("plugin"));
    assert_eq!(items[0]["target"].as_str(), Some("hook-a"));
    assert_eq!(items[0]["has_schema"].as_bool(), Some(false));

    let stores = call(&admin, &op, "GET", "/plugins?type=store", &[], b"");
    assert_eq!(stores.status, 200, "{}", stores.body);
    let page = parsed(&stores);
    let items: Vec<&Value> = page["items"].as_array().expect("items").iter().collect();
    assert_eq!(items.len(), 1, "{}", stores.body);
    assert_eq!(items[0]["name"].as_str(), Some("store-b"));
}

#[test]
fn restart_honors_if_match_and_is_accepted_with_202() {
    let admin = admin("");
    let op = who("op", "full", None);
    let confirm = br#"{"confirm":true}"#;
    let stale = call(
        &admin,
        &op,
        "POST",
        "/restart",
        &[("If-Match", "\"stale\"")],
        confirm,
    );
    assert_eq!(stale.status, 409, "{}", stale.body);
    assert!(
        admin.node.readiness_reasons().is_empty(),
        "a stale restart drains nothing"
    );
    let accepted = call(&admin, &op, "POST", "/restart", &[], confirm);
    assert_eq!(accepted.status, 202, "{}", accepted.body);
    has_all(
        &parsed(&accepted),
        &["restarting", "note", "incarnation_before"],
        &accepted.body,
    );
}

#[test]
fn config_settings_reads_as_its_view_with_the_config_etag() {
    let admin = admin("security:\n  blocked_metadata_hosts: [a.example]\n");
    let read = call(
        &admin,
        &who("op", "full", None),
        "GET",
        "/config/settings",
        &[],
        b"",
    );
    assert_eq!(read.status, 200, "{}", read.body);
    assert!(read.etag.is_some(), "an ETag");
    let view = parsed(&read);
    assert_eq!(view["applied"].as_bool(), Some(false), "{}", read.body);
    assert!(view["config_version"].as_u64().is_some(), "{}", read.body);
    assert!(view["settings"]["security"].is_object(), "{}", read.body);
}

#[test]
fn a_hook_reads_with_the_config_etag_and_states_its_status_view() {
    let admin = admin(HOOKS);
    let op = who("op", "full", None);
    for target in ["/hooks", "/hooks/h", "/hooks/h/status"] {
        let read = call(&admin, &op, "GET", target, &[], b"");
        assert_eq!(read.status, 200, "{target}: {}", read.body);
        assert!(read.etag.is_some(), "{target} carries the config ETag");
    }
    let status = call(&admin, &op, "GET", "/hooks/h/status", &[], b"");
    let view = parsed(&status);
    has_all(
        &view,
        &[
            "name",
            "desired",
            "reported",
            "drift",
            "drift_keys",
            "metrics",
            "as_of",
            "source",
        ],
        &status.body,
    );
    assert!(view["metrics"].is_array(), "{}", status.body);
    assert_eq!(
        strs(&view["desired"], "settings_keys"),
        ["a"],
        "{}",
        status.body
    );
}

#[test]
fn a_hook_write_answers_the_hook_view() {
    let config = crate::tests::WriteConfig::new("");
    let settled = busbar_config::load::read(&config.source).expect("settled hook fixture");
    let node = Arc::new(
        Node::default()
            .signing(busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("a signer")),
    );
    let admin = Admin::new(node, Chain(vec![Link::Keys]), &settled, "1.6.0", false)
        .rebuilding(|_| Ok((Vec::new(), Chain(vec![Link::Keys]), Chain(vec![Link::Keys]))));
    let op = who("op", "full", None);
    let view_of = |answer: &Answer| {
        let view = parsed(answer);
        has_all(
            &view,
            &["name", "kind", "transport", "settings_keys", "attachments"],
            &answer.body,
        );
        assert_eq!(view["name"].as_str(), Some("h"), "{}", answer.body);
    };
    let posted = br#"{"name":"h","config":{"module":"m","settings":{"a":1}}}"#;
    let created = call(&admin, &op, "POST", "/hooks", &[], posted);
    assert_eq!(created.status, 201, "{created:?}");
    view_of(&created);
    let upserted = call(&admin, &op, "POST", "/hooks", &[], posted);
    assert_eq!(upserted.status, 200, "{}", upserted.body);
    view_of(&upserted);
    let put = call(
        &admin,
        &op,
        "PUT",
        "/hooks/h",
        &[],
        br#"{"module":"m","settings":{"a":1}}"#,
    );
    assert_eq!(put.status, 200, "{}", put.body);
    view_of(&put);
    let patched = call(
        &admin,
        &op,
        "PATCH",
        "/hooks/h/settings",
        &[],
        br#"{"edit":{"set":{"a":1}}}"#,
    );
    assert_eq!(patched.status, 200, "{}", patched.body);
    view_of(&patched);
}

#[test]
fn a_hook_attachment_is_put_and_deleted_through_its_routes() {
    let config = crate::tests::WriteConfig::new(HOOKS);
    let admin = admin(&config.source)
        .rebuilding(|_| Ok((Vec::new(), Chain(vec![Link::Keys]), Chain(vec![Link::Keys]))));
    let op = who("op", "full", None);
    let last = br#"{"position":"last"}"#;
    let put = call(&admin, &op, "PUT", "/hooks/h/attachments/pools", &[], last);
    assert_eq!(put.status, 200, "{}", put.body);
    assert_eq!(parsed(&put)["name"].as_str(), Some("h"), "{}", put.body);
    let absent = call(
        &admin,
        &op,
        "DELETE",
        "/hooks/h/attachments/streams",
        &[],
        b"",
    );
    assert_eq!(absent.status, 404, "{}", absent.body);
    assert!(absent.refusal.is_some(), "a refusal, not an unserved route");
    let bad = call(
        &admin,
        &op,
        "PUT",
        "/hooks/h/attachments/pools",
        &[],
        br#"{"position":true}"#,
    );
    assert_eq!(bad.status, 400, "{}", bad.body);
}

#[test]
fn an_overlay_reset_names_the_section_it_reset() {
    let admin = admin("");
    let op = who("op", "full", None);
    for section in ["groups", "plugin_versions", "identity-providers", "export"] {
        let reset = call(
            &admin,
            &op,
            "DELETE",
            &format!("/overlay/{section}"),
            &[],
            b"",
        );
        assert_eq!(reset.status, 200, "{section}: {}", reset.body);
        let view = parsed(&reset);
        has_all(&view, &["reset", "config_version", "changed"], &reset.body);
        assert_eq!(view["reset"].as_str(), Some(section), "{}", reset.body);
    }
}

#[test]
fn a_key_takes_allow_caller_credential_on_mint_and_patch() {
    let admin = admin("");
    let op = who("op-acc", "full", None);
    let minted = call(
        &admin,
        &op,
        "POST",
        "/keys",
        &[],
        br#"{"name":"b","allow_caller_credential":["*"]}"#,
    );
    assert_eq!(minted.status, 201, "{}", minted.body);
    assert!(
        minted.body.contains(r#""allow_caller_credential":["*"]"#),
        "{}",
        minted.body
    );
    let id = admin.node.keys().list()[0].id.clone();
    let body = br#"{"allow_caller_credential":[]}"#;
    let patched = call(&admin, &op, "PATCH", &format!("/keys/{id}"), &[], body);
    assert_eq!(patched.status, 200, "{}", patched.body);
    assert!(
        patched.body.contains(r#""allow_caller_credential":[]"#),
        "{}",
        patched.body
    );
}

#[test]
fn an_operation_reads_by_its_idempotency_key_and_config_writes_honor_it() {
    let (store, _held) = crate::issuer::shared_tests::fixture::store("parity-op-idemp");
    let settled =
        busbar_config::load::read("config_version: 1\nproviders: {}\nauth: {chain: [anonymous]}\n")
            .expect("settled");
    let node = Arc::new(
        Node::default()
            .storing(Some(Arc::clone(&store)))
            .signing(busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("signer")),
    );
    let admin = Admin::new(node, Chain(vec![Link::Keys]), &settled, "1.6.0", false);
    let op = who("op-ops", "full", None);
    let key = [("Idempotency-Key", "parity-op-1")];
    let first = call(&admin, &op, "DELETE", "/overlay/groups", &key, b"");
    assert_eq!(first.status, 200, "{}", first.body);
    let again = call(&admin, &op, "DELETE", "/overlay/groups", &key, b"");
    assert_eq!(again.status, 200, "{}", again.body);
    assert!(
        again
            .fields
            .iter()
            .any(|(n, v)| *n == "idempotent-replayed" && v == "true"),
        "the retry is the first answer replayed: {:?}",
        again.fields
    );
    let read = call(&admin, &op, "GET", "/operations/parity-op-1", &[], b"");
    assert_eq!(read.status, 200, "{}", read.body);
    let view = parsed(&read);
    has_all(
        &view,
        &["idempotency_key", "operation_id", "state", "principal"],
        &read.body,
    );
    assert_eq!(view["idempotency_key"].as_str(), Some("parity-op-1"));
    assert_eq!(view["state"].as_str(), Some("applied"));
    let unknown = call(&admin, &op, "GET", "/operations/parity-none", &[], b"");
    assert_eq!(unknown.status, 404, "{}", unknown.body);
    let other = call(
        &admin,
        &op,
        "GET",
        "/operations/parity-op-1?principal=someone",
        &[],
        b"",
    );
    assert_eq!(other.status, 403, "{}", other.body);
}

#[test]
fn the_config_tree_and_the_release_and_plugin_verbs_are_served() {
    let admin = admin("");
    let op = who("op", "full", None);
    let tree = call(&admin, &op, "GET", "/config/tree", &[], b"");
    assert_eq!(tree.status, 200, "{}", tree.body);
    assert!(tree.etag.is_some(), "an ETag");
    let view = parsed(&tree);
    has_all(
        &view,
        &["view", "layer", "config_version", "config_generation"],
        &tree.body,
    );
    assert_eq!(view["view"].as_str(), Some("effective"));

    let commit = call(
        &admin,
        &op,
        "POST",
        "/commit-upgrade",
        &[],
        br#"{"version":"1.6.0"}"#,
    );
    assert_eq!(commit.status, 200, "{}", commit.body);
    let view = parsed(&commit);
    has_all(
        &view,
        &["committed", "committed_at", "seq", "hash"],
        &commit.body,
    );
    assert_eq!(view["committed"].as_str(), Some("1.6.0"));
    let other = call(
        &admin,
        &op,
        "POST",
        "/commit-upgrade",
        &[],
        br#"{"version":"9.9.9"}"#,
    );
    assert_eq!(other.status, 409, "{}", other.body);

    let reopen = call(&admin, &op, "POST", "/plugins/store/main/reopen", &[], b"");
    assert_eq!(reopen.status, 409, "{}", reopen.body);
    let unknown = call(&admin, &op, "POST", "/plugins/store/none/reopen", &[], b"");
    assert_eq!(unknown.status, 404, "{}", unknown.body);
    assert!(
        unknown.refusal.is_some(),
        "a refusal, not an unserved route"
    );

    let broke = call(&admin, &op, "POST", "/chain-break", &[], b"");
    assert!(
        broke.refusal.is_some() || broke.status == 204,
        "served: {}",
        broke.body
    );
    assert_ne!(broke.status, 404, "{}", broke.body);
}

#[test]
fn a_settings_put_keeps_a_section_stated_null() {
    let config =
        crate::tests::WriteConfig::new("security:\n  blocked_metadata_hosts: [a.example]\n");
    let admin = admin(&config.source)
        .rebuilding(|_| Ok((Vec::new(), Chain(vec![Link::Keys]), Chain(vec![Link::Keys]))));
    let put = call(
        &admin,
        &who("op", "full", None),
        "PUT",
        "/config/settings",
        &[],
        br#"{"security":null}"#,
    );
    assert_eq!(put.status, 200, "{}", put.body);
    assert!(
        parsed(&put)["settings"]["security"].is_object(),
        "null keeps the section: {}",
        put.body
    );
}

#[test]
fn a_missing_precondition_is_told_precondition_required() {
    let body = crate::refusal(&Answer::new(428, ""), "r_1");
    assert!(
        body.contains(r#""reason":"precondition_required""#),
        "{body}"
    );
}

/// The members of the JSON object `view`, sorted.
fn members(view: &Value, body: &str) -> Vec<String> {
    let object = view
        .as_object()
        .unwrap_or_else(|| panic!("an object: {body}"));
    let mut names: Vec<String> = object.into_iter().map(|(k, _)| k.to_string()).collect();
    names.sort();
    names
}

/// CRYPTO-SEAM §2.4, ADMIN-API-1.6 §10.1 (E-17; busbar-engine-fips `ci/release.sh` reads `state.crypto` here): the
/// `core/process` instance states the linked crypto backend as `state.crypto`, exactly `{backend, module, api,
/// validated_mode, validation}`, with a state schema naming the same five; `/info.crypto` carries the same values
/// from the one computation (`validated_mode` only from `VALIDATION.is_some()`).
#[test]
fn core_process_states_the_linked_crypto_backend_and_info_states_the_same() {
    let admin = admin("");
    let op = who("op", "full", None);
    let process = call(
        &admin,
        &op,
        "GET",
        "/kinds/core/instances/process",
        &[],
        b"",
    );
    assert_eq!(process.status, 200, "{}", process.body);
    let view = parsed(&process);
    assert_eq!(view["id"].as_str(), Some("process"), "{}", process.body);
    let crypto = &view["state"]["crypto"];
    let five = ["api", "backend", "module", "validated_mode", "validation"];
    assert_eq!(members(crypto, &process.body), five, "{}", process.body);
    assert_eq!(crypto["backend"].as_str(), Some(busbar_crypto::BACKEND));
    assert_eq!(
        crypto["module"].as_str(),
        Some(busbar_crypto::module_version())
    );
    assert_eq!(crypto["api"].as_u64(), Some(u64::from(busbar_crypto::API)));
    assert_eq!(crypto["validation"].as_str(), busbar_crypto::VALIDATION);
    assert_eq!(
        crypto["validated_mode"].as_bool(),
        Some(busbar_crypto::VALIDATION.is_some()),
        "{}",
        process.body
    );
    let mut stated = strs(&view["state_schema"]["properties"]["crypto"], "required");
    stated.sort();
    assert_eq!(
        stated, five,
        "the state schema names the same five: {}",
        process.body
    );

    let info = call(&admin, &op, "GET", "/info", &[], b"");
    assert_eq!(info.status, 200, "{}", info.body);
    let info_view = parsed(&info);
    let info_crypto = &info_view["crypto"];
    for member in five {
        assert_eq!(
            info_crypto[member], crypto[member],
            "/info.crypto.{member} is state.crypto.{member}: {}",
            info.body
        );
    }
}

/// busbar-engine-fips smoke (`/plugins?type=store` marks the compiled-in `busbar-store-memory`): `GET /plugins` lists
/// every admitted image, a compiled-in one as `loader: compiled-in` with no file, while `/info`'s
/// `build.plugins_loaded` names only the dropped-in ones.
#[test]
fn plugins_lists_a_compiled_in_store_that_info_does_not_count_as_loaded() {
    let mut admin = admin("");
    admin.loaded_plugins.push(LoadedPlugin {
        file: String::new(),
        name: "busbar-store-memory".into(),
        kind: "store",
        version: "1.6.0".into(),
    });
    let op = who("op", "full", None);
    let stores = call(&admin, &op, "GET", "/plugins?type=store", &[], b"");
    assert_eq!(stores.status, 200, "{}", stores.body);
    let page = parsed(&stores);
    let items = page["items"].as_array().expect("items");
    let memory = items
        .iter()
        .find(|row| row["name"].as_str() == Some("busbar-store-memory"))
        .unwrap_or_else(|| panic!("the compiled-in store is listed: {}", stores.body));
    assert_eq!(memory["loader"].as_str(), Some("compiled-in"), "{memory:?}");
    assert!(
        memory["file"].is_null(),
        "a compiled-in image has no file: {memory:?}"
    );
    assert_eq!(memory["type"].as_str(), Some("store"), "{memory:?}");
    assert!(
        items
            .iter()
            .any(|row| row["name"].as_str() == Some("store-b")),
        "the dropped-in store stays listed: {}",
        stores.body
    );

    let info = call(&admin, &op, "GET", "/info", &[], b"");
    let info_view = parsed(&info);
    let loaded = &info_view["build"]["plugins_loaded"];
    let names: Vec<&str> = loaded
        .as_array()
        .expect("plugins_loaded")
        .iter()
        .filter_map(|row| row["name"].as_str())
        .collect();
    assert_eq!(names, ["hook-a", "store-b"], "{}", info.body);
}

/// BUSBAR-6022 (`plugins.trust.fips_strict: false` on a FIPS backend; rc1 `fips_plugins_contract`): every listed
/// plugin carries the `fips` object `{status, compliant, notice}` its tier states, and each loaded plugin the backend
/// does not verify is named by one `non_fips_plugin_loaded` warning on `/info`; a verified one by none.
#[test]
fn a_fips_backends_tiers_surface_on_the_plugin_rows_and_as_info_warnings() {
    let notice =
        "engine is running in FIPS mode; third-party plugin 'acme-store-tier' (publisher 'acme') \
                  cannot be verified as FIPS-compliant";
    busbar_host::image::note_fips("acme-store-tier", Some(("unverified", Some(notice.into()))));
    busbar_host::image::note_fips("busbar-store-tierver", Some(("fips_verified", None)));
    let mut admin = admin("");
    for (file, name) in [
        ("acme-store-tier.tar.gz", "acme-store-tier"),
        ("", "busbar-store-tierver"),
    ] {
        admin.loaded_plugins.push(LoadedPlugin {
            file: file.into(),
            name: name.into(),
            kind: "store",
            version: "1.6.0".into(),
        });
    }
    let op = who("op", "full", None);
    let stores = call(&admin, &op, "GET", "/plugins?type=store", &[], b"");
    assert_eq!(stores.status, 200, "{}", stores.body);
    let page = parsed(&stores);
    let row = |name: &str| {
        page["items"]
            .as_array()
            .expect("items")
            .iter()
            .find(|row| row["name"].as_str() == Some(name))
            .cloned()
            .unwrap_or_else(|| panic!("{name} is listed: {}", stores.body))
    };
    let unverified = row("acme-store-tier");
    assert_eq!(
        unverified["fips"]["status"].as_str(),
        Some("unverified"),
        "{unverified:?}"
    );
    assert_eq!(
        unverified["fips"]["compliant"].as_bool(),
        Some(false),
        "{unverified:?}"
    );
    assert_eq!(
        unverified["fips"]["notice"].as_str(),
        Some(notice),
        "{unverified:?}"
    );
    let verified = row("busbar-store-tierver");
    assert_eq!(
        verified["fips"]["status"].as_str(),
        Some("fips_verified"),
        "{verified:?}"
    );
    assert_eq!(
        verified["fips"]["compliant"].as_bool(),
        Some(true),
        "{verified:?}"
    );
    assert!(verified["fips"]["notice"].is_null(), "{verified:?}");
    assert!(
        row("store-b").get("fips").is_none(),
        "a plugin no FIPS backend classified states no fips object: {}",
        stores.body
    );

    let info = call(&admin, &op, "GET", "/info", &[], b"");
    assert_eq!(info.status, 200, "{}", info.body);
    let info_view = parsed(&info);
    let warned: Vec<String> = info_view["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .filter(|w| w["code"].as_str() == Some("non_fips_plugin_loaded"))
        .map(|w| w["message"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert_eq!(warned.len(), 1, "{}", info.body);
    assert!(
        warned[0].contains("plugin 'acme-store-tier' (1.6.0) is unverified")
            && warned[0].contains(notice),
        "{warned:?}"
    );
}
