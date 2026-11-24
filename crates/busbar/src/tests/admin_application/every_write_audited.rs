// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-WRITE-AUDIT-TABLE: on a served root, every admin write an authorized caller sends, accepted
//! or refused by its handler, writes exactly ONE audit row, and that row names the action the served
//! document states on the operation (`x-busbar-audit-action`) and carries the request's id and its
//! `Idempotency-Key`. The table is the served document: every non-GET operation it describes must
//! have a case here, so a new write cannot ship unaudited. Scope refusals are not in the table: they
//! record `admin.forbidden`, once per principal and window (docs/admin-api.md, "Audit").
//!
//! The Config mutation class admits 10 writes a minute per principal, so the table runs in chunks of
//! [`CHUNK`] writes, each chunk its own isolated root.

use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait as _};

/// Writes per isolated root: under the Config class budget (10 a minute per principal).
const CHUNK: usize = 6;
/// Chunk tests below; every chunk asserts the table fits, so a grown table fails until a chunk is added.
const CHUNKS: usize = 8;

/// One refused write per operation, keyed by `x-busbar-verb`: (method, concrete path, body). Each
/// is refused by the operation's own handler on the bare served root (an unknown target, a body the
/// handler rejects, or a precondition the root does not meet).
const REFUSED: &[(&str, &str, &str, Option<&str>)] = &[
    (
        "put_admin_auth",
        "PUT",
        "/admin-auth",
        Some(r#"{"admin_auth":["definitely-not-a-module"]}"#),
    ),
    (
        "post_auth_cache_flush",
        "POST",
        "/auth/cache/flush",
        Some("["),
    ),
    (
        "post_config_apply",
        "POST",
        "/config/apply",
        Some(r#"{"config":{"not_a_config_key":true}}"#),
    ),
    ("post_config_reload", "POST", "/config/reload", Some("[")),
    (
        "post_config_rollback",
        "POST",
        "/config/rollback",
        Some(r#"{"version":424242}"#),
    ),
    ("put_config_settings", "PUT", "/config/settings", Some("{")),
    (
        "post_config_validate",
        "POST",
        "/config/validate",
        Some("{"),
    ),
    (
        "post_groups",
        "POST",
        "/groups",
        Some(r#"{"name":"awt","config":{"parent":"ghost"}}"#),
    ),
    ("delete_groups_name", "DELETE", "/groups/ghost", None),
    ("patch_groups_name", "PATCH", "/groups/ghost", Some("{}")),
    (
        "put_groups_name",
        "PUT",
        "/groups/ghost",
        Some(r#"{"config":{}}"#),
    ),
    ("post_hooks", "POST", "/hooks", Some("{")),
    ("delete_hooks_name", "DELETE", "/hooks/ghost", None),
    (
        "put_hooks_name",
        "PUT",
        "/hooks/ghost",
        Some(r#"{"config":{"kind":"tap","module":"test-hook"}}"#),
    ),
    (
        "patch_hooks_name_settings",
        "PATCH",
        "/hooks/ghost/settings",
        Some(r#"{"settings":{}}"#),
    ),
    ("post_keys", "POST", "/keys", Some("{")),
    ("delete_keys_id", "DELETE", "/keys/vk_nope", None),
    ("patch_keys_id", "PATCH", "/keys/vk_nope", Some("{}")),
    ("post_keys_id_revoke", "POST", "/keys/vk_nope/revoke", None),
    ("post_keys_id_rotate", "POST", "/keys/vk_nope/rotate", None),
    ("delete_overlay_section", "DELETE", "/overlay/nosuch", None),
    ("post_plugins", "POST", "/plugins", Some("{")),
    (
        "post_plugins_inspect",
        "POST",
        "/plugins/inspect",
        Some("{"),
    ),
    ("post_plugins_reload", "POST", "/plugins/reload", Some("[")),
    (
        "post_plugins_rollback",
        "POST",
        "/plugins/rollback",
        Some("{"),
    ),
    ("delete_plugins_file", "DELETE", "/plugins/ghost.wasm", None),
    ("post_restart", "POST", "/restart", None),
    (
        "plane_record_write",
        "POST",
        "/plane-record-write",
        Some("{}"),
    ),
    ("chain_break", "POST", "/chain-break", Some("{}")),
    ("store_restore", "POST", "/store-restore", Some("{}")),
    ("commit_upgrade", "POST", "/commit-upgrade", Some("{}")),
    ("adjust", "POST", "/adjust", Some("{}")),
    (
        "amend_rate_history",
        "POST",
        "/ledger/amend-rate-history",
        Some("{}"),
    ),
    ("recovery_list", "POST", "/ledger/recovery/list", Some("{")),
    (
        "recovery_resolve",
        "POST",
        "/ledger/recovery/resolve",
        Some("{}"),
    ),
    (
        "put_hooks_name_attachments_target",
        "PUT",
        "/hooks/ghost/attachments/t",
        Some(r#"{"position":"last"}"#),
    ),
    (
        "delete_hooks_name_attachments_target",
        "DELETE",
        "/hooks/ghost/attachments/t",
        None,
    ),
    (
        "post_plugins_kind_name_reopen",
        "POST",
        "/plugins/hook/ghost/reopen",
        None,
    ),
    ("trust_approve", "POST", "/trust/approve", Some("{}")),
    ("trust_revoke", "POST", "/trust/revoke", Some("{}")),
    (
        "member_approve",
        "POST",
        "/identity-providers/ghost/approve",
        Some(
            r#"{"fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
        ),
    ),
];

const PREFIX: &str = "/api/v1/admin";

/// Writes with no handler refusal on a root with a configured Store: `chain_break` takes no input and
/// applies there (204, as `a_booted_nodes_recovery_verbs_reach_its_configured_store_through_the_book`
/// states). `post_plugins_reload` reads no body and, on a root not started from files, reloads the
/// Store's plugins (handlers.rs `reload_plugins` -> `reload_store_plugins`), answering 200. Each case
/// is sent and audited the same way, as applied.
const APPLIED_ON_A_STORE: &[&str] = &["chain_break", "post_plugins_reload"];

/// A served root with the operator token `admintok` (full scope) and nothing else configured.
/// `from_files`: the root was started from `config.json` and `providers.json` on disk, as a
/// deployment that accepts group and hook changes is (an ephemeral root has no disk base to build
/// their configuration generation on, and refuses them); otherwise it is the bare ephemeral root.
async fn serve(
    case: &str,
    from_files: bool,
) -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<()>,
    crate::distribution::rig::native_admin::Kept,
) {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store(&format!("{case}-actual-store"));
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let plugin_document = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    // The deployment states its own plaintext `listen` posture, so the base files a group or hook
    // change rebuilds its configuration generation from validate as the booted document did.
    // Name the built-in key verifier: an empty data chain is refused when a write rebuilds it.
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture listener" },
        "auth": { "chain": ["keys"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "plugins": plugin_document,
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let mut serving = crate::distribution::rig::native_admin::AdminServing::new(
        &document,
        crate::root::test_plugins::trusted_config(&directory),
    );
    if from_files {
        let config_path = directory.join("config.json");
        std::fs::write(
            &config_path,
            json::to_vec_pretty(&document).expect("serialize the base configuration"),
        )
        .expect("write the base configuration");
        let providers_path = directory.join("providers.json");
        std::fs::write(&providers_path, b"{}").expect("write the empty provider definitions");
        serving = serving.config_paths(Some(config_path), Some(providers_path));
    }
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(serving).await;
    prepared.serve(app).await.into_parts()
}

/// Every write the served document describes: (`x-busbar-verb`, `x-busbar-audit-action`), sorted by verb.
async fn served_writes(addr: std::net::SocketAddr) -> Vec<(String, Option<String>)> {
    let doc = crate::root::test_plugins::operator_client()
        .get(format!("http://{addr}{PREFIX}/openapi.json"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .expect("the served root answers its document");
    assert_eq!(doc.status().as_u16(), 200, "the document is served");
    let doc = json::parse_value(&doc.bytes().await.unwrap()).expect("the document is JSON");
    let mut writes = Vec::new();
    for (path, item) in doc["paths"].as_object().expect("the document has paths") {
        for (method, op) in item.as_object().expect("a path item is an object") {
            if !matches!(
                method.to_ascii_lowercase().as_str(),
                "post" | "put" | "patch" | "delete"
            ) {
                continue;
            }
            let verb = op["x-busbar-verb"]
                .as_str()
                .unwrap_or_else(|| panic!("{method} {path} names its verb (x-busbar-verb)"));
            writes.push((
                verb.to_owned(),
                op["x-busbar-audit-action"].as_str().map(str::to_owned),
            ));
        }
    }
    writes.sort();
    writes.dedup();
    writes
}

/// Send one write and return (status, request id).
async fn send(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
    idempotency_key: &str,
) -> (u16, String, String) {
    let method = reqwest::Method::from_bytes(method.as_bytes()).expect("an HTTP method");
    let mut request = crate::root::test_plugins::operator_client()
        .request(method, format!("http://{addr}{PREFIX}{path}"))
        .header("authorization", "Bearer admintok")
        .header("idempotency-key", idempotency_key);
    if let Some(body) = body {
        request = request
            .header("content-type", "application/json")
            .body(body.to_owned());
    }
    let response = request
        .send()
        .await
        .unwrap_or_else(|error| panic!("the served root answers {path}: {error}"));
    let request_id = response
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .expect("every admin answer carries X-Request-Id")
        .to_owned();
    let status = response.status().as_u16();
    let answer = response.text().await.unwrap_or_default();
    (status, request_id, answer)
}

/// Every audit row's position (chain, seq): what was written before a request, so a failing
/// one-row check can show every row the request wrote, unfiltered.
fn audit_positions() -> std::collections::BTreeSet<(String, u64)> {
    every_row()
        .into_iter()
        .map(|row| (row.chain.to_string(), row.seq))
        .collect()
}

fn every_row() -> Vec<busbar_kernel::audit_ring::AuditEntry> {
    busbar_kernel::audit::auditlog::AUDIT_LOG.list_filtered(
        0,
        busbar_kernel::audit_ring::MAX_AUDIT_ENTRIES,
        None,
        None,
    )
}

/// Diagnostics for a failed one-row check: every row written since `before`, unfiltered, read now
/// and again a second later (a row that only appears late was published after the answer).
async fn rows_written_since(before: &std::collections::BTreeSet<(String, u64)>) -> String {
    let since = || {
        every_row()
            .into_iter()
            .filter(|row| !before.contains(&(row.chain.to_string(), row.seq)))
            .map(|row| format!("{row:?}"))
            .collect::<Vec<_>>()
    };
    let now = since();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let later = since();
    format!(
        "\n  rows written since the request began (now, {}):\n    {}\n  the same a second later ({}):\n    {}",
        now.len(),
        now.join("\n    "),
        later.len(),
        later.join("\n    ")
    )
}

/// The one-row rule for a request already answered `status`: exactly one row carries its request id,
/// it names `action`, its outcome matches the answer, and it seals the `Idempotency-Key`. A write
/// whose operation states no action writes no row at all.
async fn assert_one_row(
    verb: &str,
    action: Option<&str>,
    status: u16,
    request_id: &str,
    idempotency_key: &str,
    (before, answer): (&std::collections::BTreeSet<(String, u64)>, &str),
) {
    let rows: Vec<_> = busbar_kernel::audit::auditlog::AUDIT_LOG
        .list_filtered(0, busbar_kernel::audit_ring::MAX_AUDIT_ENTRIES, None, None)
        .into_iter()
        .filter(|row| row.request_id.as_deref() == Some(request_id))
        // The system row a configuration rebuild writes for the deployment's accepted plaintext
        // posture inherits the request's id (product behaviour): it is the system's, not the
        // write's own row.
        .filter(|row| {
            !(row.principal == "system" && row.action == "config.insecure_transport_accepted")
        })
        .collect();
    let Some(action) = action else {
        assert!(
            rows.is_empty(),
            "{verb} states no x-busbar-audit-action, so it writes no row: {rows:?}"
        );
        return;
    };
    if rows.len() != 1 {
        let written = rows_written_since(before).await;
        panic!(
            "{verb} (answered {status}) writes exactly one audit row, naming {action}, with request \
             id {request_id}: {rows:?}\n  the answer: {answer}{written}"
        );
    }
    let row = &rows[0];
    assert_eq!(
        row.action, action,
        "{verb} records the action its operation states: {row:?}"
    );
    let outcome = if (200..300).contains(&status) {
        "applied"
    } else {
        "rejected"
    };
    assert_eq!(
        row.outcome, outcome,
        "{verb} answered {status}, so its row is {outcome}: {row:?}"
    );
    assert_eq!(
        row.idempotency_key.as_deref(),
        Some(idempotency_key),
        "{verb} seals the request's Idempotency-Key: {row:?}"
    );
}

/// Chunk `index` of the refused table: each served write is sent once, refused, and checked.
async fn refused_chunk(index: usize) {
    let (addr, handle, _book) = serve(&format!("every_write_audited-{index}"), false).await;
    let writes = served_writes(addr).await;
    assert!(
        writes.len() <= CHUNK * CHUNKS,
        "the served document has {} writes; the chunk tests cover {}: add a chunk",
        writes.len(),
        CHUNK * CHUNKS
    );
    if index == 0 {
        for (verb, action) in &writes {
            assert!(
                action.is_some() || verb == "post_config_validate",
                "every admin write but the stateless config dry-run states its audit action: {verb}"
            );
        }
    }
    for (n, (verb, action)) in writes.iter().enumerate().skip(index * CHUNK).take(CHUNK) {
        let &(_, method, path, body) = REFUSED
            .iter()
            .find(|(name, ..)| *name == verb.as_str())
            .unwrap_or_else(|| panic!("the served write {verb} has no case in the audit table"));
        let key = format!("awt-refused-{n}");
        let before = audit_positions();
        let (status, request_id, answer) = send(addr, method, path, body, &key).await;
        assert!(
            !matches!(status, 401 | 403 | 429),
            "{verb} must reach its handler (the operator holds full scope): answered {status}"
        );
        if APPLIED_ON_A_STORE.contains(&verb.as_str()) {
            assert!(
                (200..300).contains(&status),
                "{verb} applies on a root with a configured store: answered {status}"
            );
        } else {
            assert!(
                (400..500).contains(&status),
                "{verb}'s refused case is refused by its handler: answered {status}"
            );
        }
        assert_one_row(
            verb,
            action.as_deref(),
            status,
            &request_id,
            &key,
            (&before, &answer),
        )
        .await;
    }
    handle.abort();
}

macro_rules! refused_chunks {
    ($($name:ident = $index:expr, $child:literal;)*) => {$(
        #[tokio::test]
        async fn $name() {
            const CHILD: &str = $child;
            const WITNESS: &str = concat!("actual root case ", stringify!($name), " completed");
            isolated!(CHILD, WITNESS);
            refused_chunk($index).await;
            println!("{WITNESS}");
        }
    )*};
}

refused_chunks! {
    every_refused_write_is_audited_once_0 = 0, "BUSBAR_ADMIN_BOOT_A11D0E7A0000";
    every_refused_write_is_audited_once_1 = 1, "BUSBAR_ADMIN_BOOT_A11D0E7A0001";
    every_refused_write_is_audited_once_2 = 2, "BUSBAR_ADMIN_BOOT_A11D0E7A0002";
    every_refused_write_is_audited_once_3 = 3, "BUSBAR_ADMIN_BOOT_A11D0E7A0003";
    every_refused_write_is_audited_once_4 = 4, "BUSBAR_ADMIN_BOOT_A11D0E7A0004";
    every_refused_write_is_audited_once_5 = 5, "BUSBAR_ADMIN_BOOT_A11D0E7A0005";
    every_refused_write_is_audited_once_6 = 6, "BUSBAR_ADMIN_BOOT_A11D0E7A0006";
    every_refused_write_is_audited_once_7 = 7, "BUSBAR_ADMIN_BOOT_A11D0E7A0007";
}

/// The accepted side: a group's whole life and a key's whole life, each write applied and recorded
/// once under the action its operation states.
#[tokio::test]
async fn every_accepted_write_is_audited_once() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_A11D0E7A00AC";
    const WITNESS: &str = "actual root case every_accepted_write_is_audited_once completed";
    isolated!(CHILD, WITNESS);
    let (addr, handle, _book) = serve("every_write_audited-accepted", true).await;
    let writes = served_writes(addr).await;
    let action_of = |verb: &str| {
        writes
            .iter()
            .find(|(name, _)| name == verb)
            .unwrap_or_else(|| panic!("the served document describes {verb}"))
            .1
            .clone()
    };
    let mut key_id = String::new();
    let steps: [(&str, &str, &str, Option<&str>); 8] = [
        (
            "post_groups",
            "POST",
            "/groups",
            Some(r#"{"name":"awt","config":{}}"#),
        ),
        ("patch_groups_name", "PATCH", "/groups/awt", Some("{}")),
        (
            "put_groups_name",
            "PUT",
            "/groups/awt",
            Some(r#"{"config":{}}"#),
        ),
        ("delete_groups_name", "DELETE", "/groups/awt", None),
        ("post_keys", "POST", "/keys", Some(r#"{"name":"awt"}"#)),
        ("post_keys_id_revoke", "POST", "/keys/{id}/revoke", None),
        ("delete_keys_id", "DELETE", "/keys/{id}", None),
        ("post_auth_cache_flush", "POST", "/auth/cache/flush", None),
    ];
    for (n, (verb, method, path, body)) in steps.into_iter().enumerate() {
        let path = path.replace("{id}", &key_id);
        let key = format!("awt-accepted-{n}");
        let method_name = reqwest::Method::from_bytes(method.as_bytes()).expect("an HTTP method");
        let mut request = crate::root::test_plugins::operator_client()
            .request(method_name, format!("http://{addr}{PREFIX}{path}"))
            .header("authorization", "Bearer admintok")
            .header("idempotency-key", &key);
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body.to_owned());
        }
        let before = audit_positions();
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let request_id = response
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .expect("every admin answer carries X-Request-Id")
            .to_owned();
        let text = response.text().await.unwrap_or_default();
        let answer = json::parse_value(text.as_bytes()).unwrap_or_default();
        assert!(
            (200..300).contains(&status),
            "{verb} {path} is accepted: {status} {answer}"
        );
        if verb == "post_keys" {
            key_id = answer["id"]
                .as_str()
                .expect("a minted key names its id")
                .to_owned();
        }
        assert_one_row(
            verb,
            action_of(verb).as_deref(),
            status,
            &request_id,
            &key,
            (&before, &text),
        )
        .await;
    }
    handle.abort();
    println!("{WITNESS}");
}
